//! Update gate.
//!
//! The toolset talks to one public text file. If that file names a version
//! newer than the one compiled in, the window is replaced by a blocking notice
//! and stays that way until the reader fetches the new build. If the check
//! cannot complete - offline, proxy down, host renamed - nothing is blocked. A
//! network fault must never lock a working toolset, so the gate only ever closes
//! on a positive answer.
//!
//! ## Feed format
//!
//! Plain text, `key=value`, one per line, `#` starts a comment. Plain text
//! rather than JSON because the only writer is a human editing one file, and a
//! stray comma in JSON takes the gate down silently.
//!
//! ```text
//! version=49.0.0
//! url=https://example.invalid/PS3-AIO-Rust_v49.exe
//! notes=Optional one-line summary shown in the notice.
//! ```
//!
//! ## Transport
//!
//! WinHTTP, not a Rust HTTP crate. It is already linked into every Windows
//! process, uses the OS certificate store and the user's proxy settings, and
//! needs no vendored TLS stack. The alternative was a new dependency tree for
//! one GET request.

use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The version compiled into this binary. `Cargo.toml` is the single source.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// True when the image was compiled with `PS3AIO_TEST_BUILD` set.
///
/// A test image is byte-identical to the release except for this flag, and the
/// flag only changes three things: the title bar, the build line in the footer,
/// and the update gate (off, so a test build never offers to replace itself with
/// a release). It exists so a build that is meant to be thrown away says so on
/// screen - a test exe that looks exactly like the released one is a test exe
/// that ends up published.
pub const TEST_BUILD: bool = option_env!("PS3AIO_TEST_BUILD").is_some();

/// `48.0.0` -> `48`. The sidebar shows the major only.
///
/// Derived rather than written into the label by hand: a hardcoded `Toolset v48`
/// is one more place to forget on a bump, and a window that claims a version it
/// is not makes the gate look broken.
pub fn major_version() -> &'static str {
    APP_VERSION.split('.').next().unwrap_or(APP_VERSION)
}

/// Where the feed lives by default: a public host, reachable from anywhere.
///
/// **The feed is public on purpose.** An earlier build pointed at a Pi on the
/// LAN, which worked for exactly one machine - the one on that network. A
/// toolset other people run cannot read a `192.168.` address.
///
/// The host is a public GitHub repository holding nothing but `version.txt` and
/// the current exe. No source, no history worth reading, no credential. That
/// last part is the whole reason this is a separate repository rather than the
/// private one: a feed served from a private repository needs a token inside
/// every shipped exe, and a token inside a shipped exe cannot be rotated without
/// cutting a release. It already leaked once in this project.
///
/// `raw.githubusercontent.com` rather than GitHub Pages because it needs no
/// build step and no Pages configuration - committing the file publishes it. The
/// same repository also serves a human-facing download page via Pages, but the
/// updater never depends on that being switched on.
///
/// Three levels of override, in order: `PS3AIO_UPDATE_URL` (tests), then
/// `update_source.txt` beside the exe (moving hosts without a rebuild), then
/// this constant.
fn public_feed_url() -> &'static str {
    static S: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    S.get_or_init(|| deobf(&[0x32, 0x2E, 0x2E, 0x2A, 0x29, 0x60, 0x75, 0x75, 0x28, 0x3B, 0x2D, 0x74, 0x3D, 0x33, 0x2E, 0x32, 0x2F, 0x38, 0x2F, 0x29, 0x3F, 0x28, 0x39, 0x35, 0x34, 0x2E, 0x3F, 0x34, 0x2E, 0x74, 0x39, 0x35, 0x37, 0x75, 0x1F, 0x36, 0x34, 0x0E, 0x29, 0x31, 0x75, 0x2A, 0x29, 0x69, 0x3B, 0x33, 0x35, 0x77, 0x3C, 0x3F, 0x3F, 0x3E, 0x75, 0x37, 0x3B, 0x33, 0x34, 0x75, 0x2C, 0x3F, 0x28, 0x29, 0x33, 0x35, 0x34, 0x74, 0x2E, 0x22, 0x2E])).as_str()
}

/// The LAN mirror, tried only when the public feed cannot be read.
///
/// Kept because it costs one request and covers the case the public host is
/// blocked or down - on the machine that can reach it, updates keep working.
/// It is a fallback, never the default: it is useless to anyone else.
fn lan_feed_url() -> &'static str {
    static S: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    S.get_or_init(|| deobf(&[0x32, 0x2E, 0x2E, 0x2A, 0x60, 0x75, 0x75, 0x6B, 0x63, 0x68, 0x74, 0x6B, 0x6C, 0x62, 0x74, 0x6B, 0x74, 0x6F, 0x6F, 0x60, 0x62, 0x6A, 0x63, 0x63, 0x75, 0x2C, 0x3F, 0x28, 0x29, 0x33, 0x35, 0x34, 0x74, 0x2E, 0x22, 0x2E])).as_str()
}

fn default_feed_url() -> &'static str { public_feed_url() }

/// Repository the release assets live in. Used to derive the download URL for
/// whatever version the feed names, so a new release needs no code change here.
fn owner() -> &'static str {
    static S: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    S.get_or_init(|| deobf(&[0x1F, 0x36, 0x34, 0x0E, 0x29, 0x31])).as_str()
}
fn repo() -> &'static str {
    static S: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    S.get_or_init(|| deobf(&[0x0A, 0x09, 0x69, 0x0E, 0x35, 0x35, 0x36, 0x29, 0x3F, 0x2E])).as_str()
}

/// XOR key for the obfuscated endpoint strings above. Obfuscation, not secrecy:
/// the exe still connects to these hosts, so a packet capture reveals them. It
/// only keeps the GitHub account and the LAN host out of a plain `strings` dump.
const OBF: u8 = 0x5A;

fn deobf(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| (b ^ OBF) as char).collect()
}

/// Read token for the private repository.
///
/// Compiled in from the build environment rather than committed:
/// `PS3AIO_UPDATE_TOKEN=ghp_... cargo build --release`. A token in the source
/// tree is a token in the published tree, and a fine-grained read-only PAT on
/// one repository is still a credential.
///
/// Two runtime fallbacks, in order: `PS3AIO_UPDATE_TOKEN`, then a
/// `update_token.txt` beside the exe. The second one exists so a build made
/// without the variable can still be pointed at the repository by dropping a
/// file next to it.
const BUILD_TOKEN: Option<&str> = option_env!("PS3AIO_UPDATE_TOKEN");

/// How long the whole check is allowed to take, in milliseconds.
///
/// Short on purpose. This runs on a background thread at startup and the
/// window is usable throughout, but a check still running a minute later is
/// holding a socket open for a question nobody is waiting on.
const TIMEOUT_MS: i32 = 8000;

/// Ceiling on the feed body. The file is three short lines; anything larger is
/// a wrong URL or a hostile response, and reading it into memory unbounded is
/// the bug that turns a typo into an allocation failure.
const MAX_FEED_BYTES: usize = 8 * 1024;

/// Ceiling on a downloaded update image. The exe is ~6 MB; 128 MiB is generous
/// enough never to bite a real build and small enough that a wrong URL pointing
/// at an ISO fails fast instead of filling the disk.
pub const MAX_IMAGE_BYTES: usize = 128 * 1024 * 1024;

/// What the gate knows right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// Not asked yet, or the answer has not arrived.
    Checking,
    /// The feed could not be read. Nothing is blocked.
    Unreachable(String),
    /// Feed read, this build is current or newer.
    Current { latest: String },
    /// Feed read, a newer build exists. This is the only blocking state.
    Outdated {
        latest: String,
        url: String,
        notes: String,
    },
}

impl Status {
    /// Does this state lock the toolset?
    ///
    /// Test-only on purpose: the window asks `blocked`, which both answers this
    /// and hands back the payload it needs. Keeping the bare predicate separate
    /// is what lets the rule be asserted directly, without a `match` arm in
    /// every test.
    #[cfg(test)]
    pub fn blocks(&self) -> bool {
        matches!(self, Status::Outdated { .. })
    }
}

/// One parsed feed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Feed {
    pub version: String,
    pub url: String,
    pub notes: String,
}

/// `1.2.3` to `[1, 2, 3]`.
///
/// Tolerates a leading `v` and a trailing suffix (`48.0.0-beta`, `48.0.0.1`),
/// because a version file edited by hand picks up both. Anything that does not
/// start with three numbers is not a version, and a feed that cannot be parsed
/// is treated as unreachable rather than as current - a malformed feed must not
/// be able to silence the gate for everyone.
pub fn parse_version(s: &str) -> Option<[u32; 3]> {
    let s = s.trim();
    let s = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
    let mut out = [0u32; 3];
    let mut parts = 0usize;
    for piece in s.split('.') {
        if parts == 3 {
            break;
        }
        // A part may carry a suffix (`0-beta`); only the leading digits count.
        let digits: String = piece.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        out[parts] = digits.parse().ok()?;
        parts += 1;
    }
    if parts == 3 {
        Some(out)
    } else {
        None
    }
}

/// Is `remote` newer than `local`? Compared component by component.
///
/// Not a string comparison: `"9.0.0" > "48.0.0"` lexically, and that would let
/// a rollback pass as an update.
pub fn is_newer(remote: &str, local: &str) -> bool {
    match (parse_version(remote), parse_version(local)) {
        (Some(r), Some(l)) => r > l,
        _ => false,
    }
}

/// Parse the feed body. Returns `None` when there is no usable version line.
pub fn parse_feed(text: &str) -> Option<Feed> {
    let mut feed = Feed::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "version" => feed.version = value.to_string(),
            "url" => feed.url = value.to_string(),
            "notes" => feed.notes = value.to_string(),
            _ => {}
        }
    }
    if feed.version.is_empty() {
        None
    } else {
        Some(feed)
    }
}

/// Decide what a feed body means for this build.
///
/// Split out from the fetch so the whole decision is testable without a socket:
/// every rule that can lock someone out of their tools lives here.
pub fn evaluate(body: &str, current: &str, fallback_url: &str) -> Status {
    let Some(feed) = parse_feed(body) else {
        return Status::Unreachable("feed has no version line".to_string());
    };
    if !is_newer(&feed.version, current) {
        return Status::Current {
            latest: feed.version,
        };
    }
    let url = download_url(&feed.version, &feed.url, fallback_url);
    Status::Outdated {
        latest: feed.version,
        url,
        notes: feed.notes,
    }
}

/// Where to fetch the image for `version`.
///
/// The asset URL is **derived from the version and the feed's own location**,
/// never read from the feed's `url` line alone. That is the difference between
/// an updater that works once and one that works for every release: a hand-
/// written `url` is one more field to get wrong at release time, and getting it
/// wrong means silently downloading a web page.
///
/// Two shapes, because there are two real ways to publish this:
///
///   - **GitHub.** The release asset has a fixed path -
///     `/{owner}/{repo}/releases/download/v{major}/{asset}` - so it is built
///     from the version with no per-release configuration.
///   - **Self-hosted.** The image sits beside the feed, so it is resolved
///     relative to the feed's own directory. That is what makes `host_update.ps1`
///     work with no client-side configuration at all: point the exe at
///     `http://box:8088/version.txt` and the image is `http://box:8088/...exe`.
///
/// An explicit `.exe` in either argument still wins, which is how a mirror, a
/// CDN, or the test harness names a file directly.
///
/// The tag and filename carry the **major** only - the feed says `53.0.0`, the
/// asset is `PS3-AIO-Rust_v53.exe` - so the normalisation happens here and
/// nowhere else.
fn download_url(version: &str, feed_url: &str, fallback: &str) -> String {
    for candidate in [feed_url, fallback] {
        let c = candidate.trim();
        if c.to_ascii_lowercase().ends_with(".exe") {
            return c.to_string();
        }
    }

    let major = major_of(version);
    let asset = format!("PS3-AIO-Rust_v{major}.exe");

    // A feed inside the private repository resolves to the release asset - that
    // is the shape that repository publishes in. Any other host resolves beside
    // the feed itself, which is what makes a public feed, the LAN mirror and a
    // scratch test server all work with no client-side configuration.
    let on_private_repo = [feed_url, fallback].iter().any(|c| {
        c.trim()
            .to_ascii_lowercase()
            .contains(&format!("/{}/{}/", owner().to_ascii_lowercase(), repo().to_ascii_lowercase()))
    });
    if on_private_repo {
        return format!("https://github.com/{}/{}/releases/download/v{major}/{asset}", owner(), repo());
    }
    if let Some(dir) = parent_url(feed_url).or_else(|| parent_url(fallback)) {
        return format!("{dir}/{asset}");
    }

    // No usable feed location at all. The GitHub path is the only stable guess.
    format!("https://github.com/{}/{}/releases/download/v{major}/{asset}", owner(), repo())
}

/// `https://host/a/b/version.txt` -> `https://host/a/b`. The directory the feed
/// lives in, which is where a sibling asset lives too.
fn parent_url(url: &str) -> Option<String> {
    let url = url.trim();
    strip_scheme(url)?;
    // Trim any query or fragment first, so `version.txt?x=1` still resolves.
    let cut = url.find(['?', '#']).unwrap_or(url.len());
    let base = &url[..cut];
    let slash = base.rfind('/')?;
    // Reject `https://host` where the only slash is the scheme separator: there
    // is no directory to be a sibling of.
    let scheme_end = base.find("://")? + 3;
    if slash < scheme_end {
        return None;
    }
    Some(base[..slash].to_string())
}

fn strip_scheme(url: &str) -> Option<&str> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        Some(&url[8..])
    } else if lower.starts_with("http://") {
        Some(&url[7..])
    } else {
        None
    }
}

/// `53.0.0` -> `53`. The tag and asset name are major-only.
fn major_of(version: &str) -> String {
    let v = version.trim();
    let v = v.strip_prefix('v').or_else(|| v.strip_prefix('V')).unwrap_or(v);
    v.split('.').next().unwrap_or(v).to_string()
}

/// The short form shown next to anything named after a build: `53.0.0` -> `53`.
///
/// One place decides this so the sidebar, the gate button and the asset name can
/// never disagree about what version a reader is looking at.
pub fn display_version(version: &str) -> String {
    major_of(version)
}

/// The pre-release word off the manifest: `1.0.0-beta` -> `Beta`.
///
/// `None` for an unstaged build. Derived from `Cargo.toml` rather than written
/// next to the label by hand, so the word in the window and the version in the
/// manifest cannot disagree.
fn stage_of(version: &str) -> Option<String> {
    let v = version.trim();
    let (_, rest) = v.split_once('-')?;
    let word = rest.split('.').next().unwrap_or(rest);
    let mut chars = word.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    Some(format!(
        "{}{}",
        first.to_ascii_uppercase(),
        chars.as_str().to_ascii_lowercase()
    ))
}

/// The release as a person should read it: `1.0.3-beta` -> `v1.0.3 Beta`, and an
/// unstaged `77.0.0` -> `v77.0.0`.
///
/// Every numeric component is kept, not just the first two. Two builds a patch
/// apart used to print the same label, which is the one thing a version string
/// exists to prevent: the window said `v1.0 Beta` whether it was running 1.0.2
/// or 1.0.3, so the label could not answer "did the swap land".
///
/// Deliberately not the same function as [`display_version`]. That one is major
/// only because it names the asset file, and a space in a URL or a filename is a
/// bug. This one is for text a human looks at.
pub fn release_label() -> String {
    release_label_of(APP_VERSION)
}

/// The numeric components of a version, left to right, at least two of them.
///
/// `"1.0.3-beta"` -> `["1", "0", "3"]`. Stops at the first component that is not
/// a number, so a malformed manifest degrades to the part that still parses
/// instead of inventing a version.
fn numeric_components(version: &str) -> Vec<String> {
    let v = version.trim();
    let v = v.strip_prefix('v').or_else(|| v.strip_prefix('V')).unwrap_or(v);
    let v = v.split('-').next().unwrap_or(v);
    let mut out: Vec<String> = Vec::with_capacity(3);
    for part in v.split('.') {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        out.push(digits);
    }
    while out.len() < 2 {
        out.push("0".to_string());
    }
    out
}

/// [`release_label`] for an arbitrary version string, so the update offer can
/// name the build it is offering in the same shape as the one it is replacing.
pub fn release_label_of(version: &str) -> String {
    let numeric = numeric_components(version).join(".");
    match stage_of(version) {
        Some(stage) => format!("v{numeric} {stage}"),
        None => format!("v{numeric}"),
    }
}

/// Every place the image for `version` might be, best first.
///
/// Two real locations, because the release path has two shapes: a Release page
/// with an attached asset (when a token could publish) and the exe committed
/// into `dist/` in the tree (when it could not). An updater that only knows one
/// of them works until the first time the other happens, which is exactly the
/// kind of once-only update this is meant to avoid.
///
/// Ordered, deduplicated, and tried in turn by the downloader. A candidate that
/// 404s costs one request; a candidate that is missing from the list costs the
/// reader an update.
pub fn download_urls(version: &str, feed_url: &str, fallback: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(4);
    let primary = download_url(version, feed_url, fallback);
    out.push(primary);

    // Only add the stock location when the feed did not name an explicit file
    // and is not already pointing at the public feed: a local test server should
    // not be second-guessed with GitHub fallbacks, and the public feed's sibling
    // URL is already the primary.
    let explicit = [feed_url, fallback].iter().any(|c| {
        let c = c.trim().to_ascii_lowercase();
        c.ends_with(".exe")
    });
    let on_private_repo = [feed_url, fallback].iter().any(|c| {
        c.trim()
            .to_ascii_lowercase()
            .contains(&format!("/{}/{}/", owner().to_ascii_lowercase(), repo().to_ascii_lowercase()))
    });
    if !explicit && on_private_repo {
        let major = major_of(version);
        out.push(format!(
            "https://github.com/{}/{}/raw/main/dist/PS3-AIO-Rust_v{major}.exe",
            owner(), repo()
        ));
    }

    out.dedup();
    out
}

/// Where the feed lives, in precedence order.
///
/// 1. `PS3AIO_UPDATE_URL` - the harness and the override. Nothing on disk may
///    beat an explicit setting.
/// 2. `update_source.txt` beside the exe - one line, the feed URL. This is what
///    makes the host swappable with **no rebuild and no token**: point the file
///    at a box on the LAN and the same binary updates from there.
/// 3. The compiled default: the public feed.
/// 4. The LAN mirror, tried last. One extra request, and it covers the case the
///    public host is blocked or down on the machine that can reach it.
///
/// An explicit override is the *only* entry when one is set. Falling through to
/// the public feed after a deliberate override would mean a test harness
/// pointing at `127.0.0.1` could silently update from the real host - the test
/// would pass and prove nothing.
fn feed_urls() -> Vec<String> {
    if let Ok(v) = std::env::var("PS3AIO_UPDATE_URL") {
        let v = v.trim();
        if !v.is_empty() {
            return vec![v.to_string()];
        }
    }

    if let Some(url) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("update_source.txt")))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| t.trim().to_string())
    {
        // First non-empty, non-comment line. Tolerates a trailing comment or a
        // stray blank line, which a hand-edited file always grows.
        let candidate = url
            .lines()
            .map(|l| l.trim())
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .unwrap_or("");
        // A loopback sidecar is a test leftover, never a real update source:
        // ignore it and fall through to the compiled default rather than pin a
        // shipped copy to 127.0.0.1. The env override above is deliberately not
        // filtered - that is the channel tests point at a local server on purpose.
        if is_http_url(candidate) && !is_loopback(&host_of(candidate)) {
            return vec![candidate.to_string()];
        }
    }

    vec![default_feed_url().to_string(), lan_feed_url().to_string()]
}

/// A loopback host: `127.0.0.0/8`, `::1`, or `localhost`. The LAN mirror
/// (`192.168.`) is not loopback and stays usable.
fn is_loopback(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    h == "localhost" || h == "::1" || h.starts_with("127.")
}

/// Absolute `http://` or `https://` with a non-empty host.
fn is_http_url(s: &str) -> bool {
    match strip_scheme(s) {
        Some(rest) => !rest.is_empty() && !rest.starts_with('/'),
        None => false,
    }
}

/// Host of a URL, without scheme, credentials or path.
///
/// Used only for display. A build can be pointed at a test server by an
/// environment variable or by a sidecar file, and from the outside those are
/// invisible: a copy quietly reading `127.0.0.1` looks exactly like a copy
/// reading the public feed. Naming the host on screen turns "is this thing
/// updating?" into a one-glance answer.
fn host_of(url: &str) -> String {
    let rest = strip_scheme(url).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or(rest);
    // Drop any `user:pass@` prefix, then any `:port`.
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    authority.split(':').next().unwrap_or(authority).to_string()
}

/// The host the next check will read first. Empty when no feed is configured.
pub fn active_feed_host() -> String {
    feed_urls()
        .first()
        .map(|u| host_of(u))
        .unwrap_or_default()
}

/// The credential for the feed, in precedence order.
///
/// **The sidecar beats the baked-in token, and that ordering is deliberate.**
/// A token compiled into the exe cannot be rotated without cutting a release,
/// so when it dies every build that carries it stops seeing updates - which is
/// exactly the state this toolset was in. A file beside the exe can be replaced
/// in ten seconds. If the baked-in value were checked first, a dead one would
/// shadow a working sidecar and there would be no way to recover without a
/// rebuild, so the file wins.
///
/// The environment variable is above both because it is the test and harness
/// path: nothing on disk should be able to override an explicit setting.
fn feed_token() -> Option<String> {
    if let Ok(t) = std::env::var("PS3AIO_UPDATE_TOKEN") {
        let t = t.trim().to_string();
        if !t.is_empty() {
            return Some(t);
        }
    }

    // A file beside the exe. Read errors are not fatal - no token simply means
    // the request goes out unauthenticated, which succeeds on a public feed and
    // 404s on a private one.
    if let Some(path) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("update_token.txt")))
    {
        if let Ok(text) = std::fs::read_to_string(path) {
            let text = text.trim();
            if !text.is_empty() {
                return Some(text.to_string());
            }
        }
    }

    BUILD_TOKEN
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
}

/// A URL that lives behind the baked-in token: the private source repository or
/// the GitHub API. The public feed and the LAN mirror are not - and must be
/// fetched with NO Authorization header. raw.githubusercontent returns 404 (not
/// 401) for a public repo the presented token cannot see, which looks exactly
/// like a dead feed. That is why a copy shared with someone else could not
/// update while the author's own machine - which falls back to the LAN mirror -
/// still could.
fn url_is_private(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    u.contains("api.github.com")
        || u.contains(&format!("/{}/{}", owner().to_ascii_lowercase(), repo().to_ascii_lowercase()))
}

/// The token to send with a request, or none. Only the private repository gets it.
fn token_for(url: &str) -> Option<String> {
    if url_is_private(url) { feed_token() } else { None }
}

/// Where the last good feed is cached.
///
/// Kept so a machine that is offline still knows the last version it was told
/// about. Without this, going offline would look identical to "current" and a
/// user could sit on an old build indefinitely without ever being told.
fn cache_path() -> Option<PathBuf> {
    let base = std::env::var("APPDATA").ok()?;
    Some(PathBuf::from(base).join("PS3AIO").join("update.txt"))
}

fn read_cache() -> Option<String> {
    let path = cache_path()?;
    let text = std::fs::read_to_string(path).ok()?;
    if text.len() > MAX_FEED_BYTES {
        return None;
    }
    Some(text)
}

fn write_cache(body: &str) {
    let Some(path) = cache_path() else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, body);
}

/// Run the check. Blocking; callers run it on a thread.
///
/// Order of preference: the feed chain, then the cache. A live read refreshes
/// the cache; a total failure falls back to it. Both failing means the gate
/// stays open, which is the deliberate failure direction.
///
/// Each feed in the chain is tried in turn. The first one that answers wins and
/// its URL is the one the download path is derived from, so the asset is fetched
/// from the same host that reported the version - not from a different host that
/// may not have the file yet.
pub fn check(current: &str) -> Status {
    let urls = feed_urls();
    let mut last_err = String::from("no feed configured");

    for url in &urls {
        match fetch(url, token_for(url).as_deref()) {
            Ok(body) => {
                write_cache(&body);
                return evaluate(&body, current, url);
            }
            Err(e) => last_err = format!("{url}: {e}"),
        }
    }

    match read_cache() {
        Some(body) => match evaluate(&body, current, &urls[0]) {
            // A cached feed can still say "outdated", and that is worth
            // honouring: the answer was true when it was fetched and the
            // only thing missing is the ability to re-confirm it.
            Status::Unreachable(_) => Status::Unreachable(last_err),
            other => other,
        },
        None => Status::Unreachable(last_err),
    }
}

/// Did this failure mean "the credential was rejected" rather than "the network
/// is down"?
///
/// Both leave the gate open, so they are equally harmless to the tools - but
/// they are not equally harmless to whoever maintains the feed. A dead token
/// looks exactly like a working gate with nothing to report: every launch is
/// silently unauthenticated, every update notice is silently skipped, and the
/// first symptom is a user on a stale build. Naming the distinction costs one
/// line of UI and removes that whole failure mode.
pub fn credential_rejected(status: &Status) -> bool {
    match status {
        // 401/403 are the credential's fault. 404 is what the contents API
        // returns for a private repository a token cannot see, which is the
        // same class of problem wearing a different number.
        Status::Unreachable(msg) => {
            msg.contains("HTTP 401") || msg.contains("HTTP 403") || msg.contains("HTTP 404")
        }
        _ => false,
    }
}

/// The reason the feed could not be read, for display. `None` when the status is
/// anything other than a failure.
///
/// The credential case gets the actionable line rather than the error code: the
/// reader cannot fix "HTTP 401", but they can act on "put a read token beside
/// the exe". The code stays in the string because it is the one piece of
/// evidence worth having when the line is reported back.
pub fn failure_reason(status: &Status) -> Option<String> {
    match status {
        Status::Unreachable(msg) if credential_rejected(status) => Some(format!(
            "Update check rejected ({msg}). Add a read token to update_token.txt beside the exe."
        )),
        _ => None,
    }
}


/// Shared handle the UI polls.
pub type Shared = Arc<Mutex<Status>>;

/// Start the check on a background thread and hand back the shared cell.
///
/// The returned cell starts at `Checking`; the UI must treat that as "usable"
/// so a slow network never delays first paint.
pub fn spawn(ctx: egui::Context) -> Shared {
    let shared: Shared = Arc::new(Mutex::new(Status::Checking));
    let cell = Arc::clone(&shared);
    let current = APP_VERSION.to_string();
    std::thread::spawn(move || {
        let status = check(&current);
        if let Ok(mut slot) = cell.lock() {
            *slot = status;
        }
        // The UI thread is sitting idle waiting for input; without this the
        // result would not be drawn until the reader moved the mouse.
        ctx.request_repaint();
    });
    shared
}

// ---------------------------------------------------------------------------
// WinHTTP
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod http {
    use super::TIMEOUT_MS;
    use std::ffi::c_void;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE,
    };

    type Handle = *mut c_void;

    /// RAII wrapper. WinHTTP leaks a handle per early return otherwise, and
    /// this function has six of them.
    struct H(Handle);
    impl Drop for H {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    /// UTF-16 with a terminating NUL, which is what every WinHTTP string
    /// parameter wants.
    fn wide(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = s.encode_utf16().collect();
        v.push(0);
        v
    }

    /// Split a URL into (secure, host, path-and-query, port).
    ///
    /// Hand-rolled rather than pulling in a URL parser for the one shape this
    /// ever sees. Only `https://` and `http://` are accepted; anything else is
    /// refused before a socket is opened.
    pub fn split(url: &str) -> Result<(bool, String, String, u16), String> {
        let (secure, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!("unsupported URL scheme: {url}"));
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => {
                let port = p
                    .parse::<u16>()
                    .map_err(|_| format!("bad port in URL: {authority}"))?;
                (h.to_string(), port)
            }
            None => (
                authority.to_string(),
                if secure { 443u16 } else { 80u16 },
            ),
        };
        if host.is_empty() {
            return Err("URL has no host".to_string());
        }
        Ok((secure, host, path.to_string(), port))
    }

    /// GET a URL and return the raw body.
    ///
    /// Split out from `get` because the self-updater needs the same request
    /// against the same hosts but wants bytes, not text, and a much higher size
    /// ceiling. Duplicating the WinHTTP sequence for the second caller would
    /// mean two places to fix the day a header or a timeout changes.
    ///
    /// Any status other than 200 is an error with the code in the message, so
    /// a 404 from a renamed repository or a 401 from a bad token reads as a
    /// diagnosis rather than a silent "no update".
    pub fn get_bytes(url: &str, token: Option<&str>, max: usize) -> Result<Vec<u8>, String> {
        get_bytes_progress(url, token, max, &mut |_, _| {})
    }

    /// Same request, reporting progress as bytes arrive.
    ///
    /// The self-updater is the only caller that needs this: a 6 MB download with
    /// no feedback reads as a hang, and a progress bar that jumps from 0 to 100
    /// is worse than no bar at all. `total` is `None` when the server did not
    /// send a `Content-Length` - a chunked or CDN-gzipped response - so the
    /// caller can show a byte count instead of a percentage.
    pub fn get_bytes_progress(
        url: &str,
        token: Option<&str>,
        max: usize,
        on: &mut dyn FnMut(u64, Option<u64>),
    ) -> Result<Vec<u8>, String> {
        let (secure, host, path, port) = split(url)?;

        let agent = wide("PS3-AIO-Toolset");
        let session = H(unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        });
        if session.0.is_null() {
            return Err("WinHttpOpen failed".to_string());
        }

        // Applies to the whole session, so it covers connect, send and receive.
        unsafe {
            windows_sys::Win32::Networking::WinHttp::WinHttpSetTimeouts(
                session.0,
                TIMEOUT_MS,
                TIMEOUT_MS,
                TIMEOUT_MS,
                TIMEOUT_MS,
            )
        };

        let host_w = wide(&host);
        let conn = H(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) });
        if conn.0.is_null() {
            return Err(format!("cannot connect to {host}"));
        }

        let verb = wide("GET");
        let path_w = wide(&path);
        let flags = if secure { WINHTTP_FLAG_SECURE } else { 0 };
        let request = H(unsafe {
            WinHttpOpenRequest(
                conn.0,
                verb.as_ptr(),
                path_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0 | flags,
            )
        });
        if request.0.is_null() {
            return Err("WinHttpOpenRequest failed".to_string());
        }

        // Follow redirects. GitHub release assets answer 302 to a signed CDN
        // URL, so without this every real download fails at the first hop with
        // "HTTP 302" - which reads like a broken feed rather than a policy.
        //
        // ALLOW (0), not ALWAYS (2): the credential is dropped when the redirect
        // leaves the host, which is what you want. The CDN URL carries its own
        // signature in the query string and needs no token, so forwarding the
        // bearer header there would leak it to a third party for nothing.
        {
            const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
            const POLICY_ALLOW: u32 = 0;
            let policy = POLICY_ALLOW;
            unsafe {
                windows_sys::Win32::Networking::WinHttp::WinHttpSetOption(
                    request.0,
                    WINHTTP_OPTION_REDIRECT_POLICY,
                    &policy as *const u32 as *mut c_void,
                    std::mem::size_of::<u32>() as u32,
                );
            }
        }

        // Two headers, not one string with an embedded CRLF: WinHTTP takes the
        // block verbatim and a header parser that disagrees about line endings
        // rejects the request before it leaves the machine.
        //
        // `vnd.github.raw` makes the contents API return the file body instead
        // of a JSON envelope. raw.githubusercontent.com ignores the header and
        // returns the body anyway, so the same request works against either
        // host - which matters because PS3AIO_UPDATE_URL can point anywhere.
        let headers = match token {
            Some(t) => format!(
                "Authorization: Bearer {t}\r\nUser-Agent: PS3-AIO-Toolset\r\nAccept: application/vnd.github.raw\r\n"
            ),
            None => "User-Agent: PS3-AIO-Toolset\r\nAccept: application/vnd.github.raw\r\n".to_string(),
        };
        let headers_w = wide(&headers);
        let hlen = headers.len() as u32;

        let sent = unsafe {
            WinHttpSendRequest(
                request.0,
                headers_w.as_ptr(),
                hlen,
                std::ptr::null(),
                0,
                0,
                0,
            )
        };
        if sent == 0 {
            return Err("request not sent".to_string());
        }
        if unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) } == 0 {
            return Err("no response".to_string());
        }

        // Status code, so a 404 is reported as a 404.
        let mut code: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        let ok = unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                &mut code as *mut u32 as *mut c_void,
                &mut len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err("status code unavailable".to_string());
        }
        if code != 200 {
            return Err(format!("HTTP {code}"));
        }

        // The declared size, when there is one. Used only for the progress
        // report - the real guard is `max`, checked per chunk below - so a
        // missing or lying Content-Length cannot break anything.
        let total: Option<u64> = {
            const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
            let mut v: u32 = 0;
            let mut l = std::mem::size_of::<u32>() as u32;
            let got = unsafe {
                WinHttpQueryHeaders(
                    request.0,
                    WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                    std::ptr::null(),
                    &mut v as *mut u32 as *mut c_void,
                    &mut l,
                    std::ptr::null_mut(),
                )
            };
            // 32-bit on purpose: `max` caps the body at 128 MiB, so a larger
            // declared length is either a lie or a response that is about to be
            // refused, and treating it as unknown is correct for both.
            if got != 0 && v > 0 {
                Some(v as u64)
            } else {
                None
            }
        };

        let mut body: Vec<u8> = total
            .map(|t| Vec::with_capacity(t.min(max as u64) as usize))
            .unwrap_or_default();
        // 16 KiB rather than 1 KiB: the exe is ~6 MB and a 1 KiB chunk makes
        // that six thousand round trips through WinHTTPReadData.
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let mut read: u32 = 0;
            let ok = unsafe {
                WinHttpReadData(
                    request.0,
                    chunk.as_mut_ptr() as *mut c_void,
                    chunk.len() as u32,
                    &mut read,
                )
            };
            if ok == 0 {
                return Err("read failed".to_string());
            }
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read as usize]);
            // Checked every chunk, not once at the end: a hostile or misdirected
            // response must not be able to grow the heap to the size of the disk
            // before anyone notices.
            if body.len() > max {
                return Err(format!("response larger than {max} bytes"));
            }
            on(body.len() as u64, total);
        }

        // A short read against a declared length is a truncated transfer, and a
        // truncated exe is exactly the failure this module exists to prevent.
        // Caught here rather than at the rename, where it would be too late.
        if let Some(t) = total {
            if (body.len() as u64) < t {
                return Err(format!("download stopped early: {} of {t} bytes", body.len()));
            }
        }

        Ok(body)
    }
}

#[cfg(windows)]
fn fetch(url: &str, token: Option<&str>) -> Result<String, String> {
    let body = http::get_bytes(url, token, MAX_FEED_BYTES)?;
    String::from_utf8(body).map_err(|_| "feed is not valid UTF-8".to_string())
}

/// Fetch the update image itself.
///
/// Same transport and same credential as the feed - a private repository's
/// release asset needs the same bearer token the feed does - but a much higher
/// ceiling and raw bytes.
///
/// `primary` is the URL the gate displayed. `version` lets the downloader work
/// out the other places the same build can live, so a release whose asset was
/// never attached (because the publishing token could not create one) still
/// installs from the copy committed into `dist/`. Each candidate is tried in
/// turn; the last error is the one reported, because it is the most informative
/// about why nothing worked.
///
/// A release download URL answers `302` to a signed CDN host, so redirects have
/// to be followed. `get_bytes` sets the redirect policy for that reason.
pub fn download(
    primary: &str,
    version: &str,
    on: &mut dyn FnMut(u64, Option<u64>),
) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    {
        let mut candidates = vec![primary.trim().to_string()];
        for extra in download_urls(version, primary, primary) {
            if !candidates.iter().any(|c| c == &extra) {
                candidates.push(extra);
            }
        }

        let mut last = String::from("no download location");
        for url in candidates {
            match http::get_bytes_progress(&url, token_for(&url).as_deref(), MAX_IMAGE_BYTES, on) {
                Ok(bytes) if bytes.len() >= 2 && &bytes[..2] == b"MZ" => return Ok(bytes),
                Ok(bytes) => {
                    // A 200 that is not an executable is an HTML error page or a
                    // login redirect. Worth one line and the next candidate.
                    last = format!("{url} served {} bytes that are not an executable", bytes.len());
                }
                Err(e) => last = format!("{url}: {e}"),
            }
        }
        Err(last)
    }
    #[cfg(not(windows))]
    {
        let _ = (primary, version, on);
        Err("the self-updater is Windows-only".to_string())
    }
}

/// Download any URL to memory with progress (firmware downloader).
#[cfg(windows)]
pub fn http_get_progress(
    url: &str,
    max: usize,
    on: &mut dyn FnMut(u64, Option<u64>),
) -> Result<Vec<u8>, String> {
    http::get_bytes_progress(url, None, max, on)
}

#[cfg(not(windows))]
fn fetch(_url: &str, _token: Option<&str>) -> Result<String, String> {
    Err("update check is Windows-only".to_string())
}

/// Read the version out of a `Cargo.toml`-shaped string.
///
/// Only used by the tests that pin the feed's expectations to the manifest, but
/// it lives here rather than in the test module so the parsing rule has one
/// home.
#[cfg(test)]
pub fn version_from_manifest(text: &str) -> Option<String> {
    let mut in_package = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package {
            if let Some(rest) = line.strip_prefix("version") {
                let rest = rest.trim_start().strip_prefix('=')?;
                let v = rest.trim().trim_matches('"').trim();
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Convenience for the UI: is the gate shut?
pub fn blocked(status: &Shared) -> Option<(String, String, String)> {
    let guard = status.lock().ok()?;
    match &*guard {
        Status::Outdated { latest, url, notes } => {
            Some((latest.clone(), url.clone(), notes.clone()))
        }
        _ => None,
    }
}

/// Unused-import guard: `Read` is required by nothing in this module now that
/// WinHTTP handles the stream, but the cache path uses `fs::read_to_string`.
#[allow(dead_code)]
fn _assert_read_in_scope(mut r: impl Read) -> std::io::Result<usize> {
    let mut buf = [0u8; 1];
    r.read(&mut buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse_three_components() {
        assert_eq!(parse_version("48.0.0"), Some([48, 0, 0]));
        assert_eq!(parse_version("  v49.1.2  "), Some([49, 1, 2]));
        assert_eq!(parse_version("V10.20.30"), Some([10, 20, 30]));
    }

    #[test]
    fn a_suffix_does_not_break_the_parse() {
        assert_eq!(parse_version("48.0.0-beta"), Some([48, 0, 0]));
        assert_eq!(parse_version("48.0.0.1"), Some([48, 0, 0]));
    }

    #[test]
    fn junk_is_not_a_version() {
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("latest"), None);
        assert_eq!(parse_version("48.0"), None);
        assert_eq!(parse_version("x.y.z"), None);
    }

    #[test]
    fn newer_is_numeric_not_lexical() {
        // The bug this exists to stop: as strings "9" sorts after "48" and
        // "48.9" sorts after "48.10", so a rollback would read as an update and
        // a real update would read as one. Components, compared as numbers.
        assert!(is_newer("49.0.0", "48.0.0"));
        assert!(!is_newer("9.0.0", "48.0.0"));
        assert!(is_newer("48.10.0", "48.9.0"));
        assert!(is_newer("48.0.1", "48.0.0"));
        assert!(!is_newer("48.0.0", "48.0.0"));
        assert!(!is_newer("47.9.9", "48.0.0"));
    }

    #[test]
    fn an_unparseable_remote_never_counts_as_newer() {
        // Otherwise a typo in the feed would block every user.
        assert!(!is_newer("garbage", "48.0.0"));
        assert!(!is_newer("", "48.0.0"));
    }

    #[test]
    fn the_feed_reads_key_value_pairs() {
        let feed = parse_feed(
            "# comment\n\nversion=49.0.0\nurl=https://example.invalid/dl\nnotes=fixes\n",
        )
        .unwrap();
        assert_eq!(feed.version, "49.0.0");
        assert_eq!(feed.url, "https://example.invalid/dl");
        assert_eq!(feed.notes, "fixes");
    }

    #[test]
    fn a_feed_without_a_version_is_not_a_feed() {
        assert!(parse_feed("url=https://example.invalid\n").is_none());
        assert!(parse_feed("").is_none());
    }

    #[test]
    fn a_newer_feed_blocks() {
        let s = evaluate("version=49.0.0\nurl=https://x\n", "48.0.0", "https://fallback");
        assert!(s.blocks());
        match s {
            Status::Outdated { latest, url, .. } => {
                assert_eq!(latest, "49.0.0");
                // `https://x` is a web page, not an image, so it is not the
                // download target: the release asset for 49 is derived instead.
                assert!(
                    url.ends_with("releases/download/v49/PS3-AIO-Rust_v49.exe"),
                    "expected the derived v49 asset, got {url}"
                );
            }
            other => panic!("expected Outdated, got {other:?}"),
        }
    }

    #[test]
    fn the_same_or_older_feed_does_not_block() {
        let same = evaluate("version=48.0.0\n", "48.0.0", "https://f");
        assert!(!same.blocks());
        let older = evaluate("version=47.0.0\n", "48.0.0", "https://f");
        assert!(!older.blocks());
    }

    #[test]
    fn a_broken_feed_does_not_block() {
        // Fail open. A malformed file must never lock anyone out.
        let s = evaluate("this is not a feed", "48.0.0", "https://f");
        assert!(!s.blocks());
        assert!(matches!(s, Status::Unreachable(_)));
    }

    /// A feed with no `url` line still produces a working download: the asset
    /// path is derived from the version, so `url` is optional rather than
    /// load-bearing. This is what makes the updater survive a hand-edited feed.
    #[test]
    fn a_feed_without_a_url_still_yields_the_release_asset() {
        let s = evaluate("version=49.0.0\n", "48.0.0", "https://fallback");
        match s {
            Status::Outdated { url, .. } => {
                assert!(
                    url.ends_with("releases/download/v49/PS3-AIO-Rust_v49.exe"),
                    "no url line must not mean no download: {url}"
                );
            }
            other => panic!("expected Outdated, got {other:?}"),
        }
    }

    #[test]
    fn only_outdated_blocks() {
        assert!(!Status::Checking.blocks());
        assert!(!Status::Current { latest: "48.0.0".into() }.blocks());
        assert!(!Status::Unreachable("offline".into()).blocks());
        assert!(Status::Outdated {
            latest: "49.0.0".into(),
            url: String::new(),
            notes: String::new()
        }
        .blocks());
    }

    #[test]
    fn the_manifest_version_is_the_one_compiled_in() {
        // The gate compares against CARGO_PKG_VERSION. If the two ever drift,
        // a build would ship believing it is a different version than the feed
        // sees, and either never prompt or prompt forever.
        let manifest = include_str!("../Cargo.toml");
        let declared = version_from_manifest(manifest).expect("Cargo.toml has a version");
        assert_eq!(declared, APP_VERSION);
        assert!(parse_version(&declared).is_some());
    }

    #[test]
    fn the_shipped_feed_names_this_exact_build() {
        // version.txt is the file that goes to the repository, and it is the
        // only thing standing between a released build and the gate.
        //
        // Equal, not "at least": one behind means the previous build is never
        // told to update, and one ahead means this build blocks itself the
        // moment it is launched. Both are silent - nobody sees a message, the
        // toolset either works when it should not or refuses when it should not.
        let feed = parse_feed(include_str!("../version.txt")).expect("version.txt has a version");
        assert_eq!(feed.version, APP_VERSION);

        // The feed carries no `url=` line: the same text is published to two
        // hosts, and a fixed url would pin it to one of them. The asset is
        // derived from wherever the feed was read, so the thing worth asserting
        // is that the derivation lands on this build's own asset - not on a
        // version that was published earlier.
        assert!(feed.url.trim().is_empty(), "the shipped feed must not pin a url");
        let major = major_of(APP_VERSION);
        let derived = download_url(APP_VERSION, default_feed_url(), "");
        assert!(
            derived.ends_with(&format!("PS3-AIO-Rust_v{major}.exe")),
            "the derived asset is not this build: {derived}"
        );
        assert!(
            is_http_url(&derived),
            "the derived asset is not an http(s) URL: {derived}"
        );
    }

    #[test]
    fn a_staged_build_reads_as_a_stage_not_a_number() {
        // "1.0.0-beta" in the manifest, "v1.0 Beta" in the window. The word is
        // derived from the version rather than typed beside it, so a bump cannot
        // leave the label claiming a stage the build is not in.
        assert_eq!(stage_of("1.0.0-beta").as_deref(), Some("Beta"));
        assert_eq!(stage_of("2.3.4-RC.1").as_deref(), Some("Rc"));
        assert_eq!(stage_of("1.0.0"), None);
        assert_eq!(stage_of("1.0.0-"), None);
        assert_eq!(stage_of("1.0.0-9"), None);
    }

    #[test]
    fn the_release_label_is_derived_from_the_manifest() {
        // The label is not a constant anyone can forget to bump. Whatever it
        // says has to be reconstructible from APP_VERSION alone.
        let label = release_label();
        assert!(label.starts_with('v'), "{label} is not a version label");
        let major = major_of(APP_VERSION);
        assert!(
            label.starts_with(&format!("v{major}")),
            "{label} does not lead with the manifest's major"
        );
        if let Some(stage) = stage_of(APP_VERSION) {
            assert!(label.ends_with(&stage), "{label} omits the stage {stage}");
        }
    }

    #[test]
    fn the_asset_name_never_picks_up_the_stage() {
        // display_version names a file; release_label goes in a sentence. If the
        // two ever became one function, a beta would download "…v1.0 Beta.exe".
        let asset_major = display_version(APP_VERSION);
        assert!(!asset_major.contains(' '), "{asset_major} would break a filename");
        assert!(!asset_major.contains('-'), "{asset_major} would break a filename");
        let derived = download_url(APP_VERSION, default_feed_url(), "");
        assert!(
            derived.ends_with(&format!("PS3-AIO-Rust_v{asset_major}.exe")),
            "{derived} is not a clean asset name"
        );
    }

    /// The sidecar file that lets a shipped exe find a self-hosted feed.
    #[test]
    fn a_sidecar_feed_url_is_recognised() {
        assert!(is_http_url("http://192.168.1.50:8099/version.txt"));
        assert!(is_http_url("https://example.invalid/x/version.txt"));
        assert!(!is_http_url(""));
        assert!(!is_http_url("# a comment"));
        assert!(!is_http_url("ftp://example.invalid/x"));
        assert!(!is_http_url("version.txt"));
        assert!(!is_http_url("http:///nohost"));
    }

    /// A hosted feed resolves its asset as a sibling of the feed, not on GitHub.
    /// This is what makes `host_update.ps1` need no client-side configuration.
    #[test]
    fn a_hosted_feed_resolves_the_asset_beside_itself() {
        let u = download_url("53.0.0", "http://192.168.1.50:8099/version.txt", "");
        assert_eq!(u, "http://192.168.1.50:8099/PS3-AIO-Rust_v53.exe");
    }

    /// Including when the feed lives in a subdirectory.
    #[test]
    fn a_hosted_feed_in_a_subdirectory_keeps_the_subdirectory() {
        let u = download_url("54.0.0", "http://pi:8099/ps3aio/version.txt", "");
        assert_eq!(u, "http://pi:8099/ps3aio/PS3-AIO-Rust_v54.exe");
    }

    /// GitHub feeds still resolve to the release asset, not a sibling path.
    #[test]
    fn a_github_feed_still_resolves_to_the_release_asset() {
        for feed in [
            "https://api.github.com/repos/ElnTsk/PS3Toolset/contents/version.txt",
            "https://raw.githubusercontent.com/ElnTsk/PS3Toolset/main/version.txt",
        ] {
            let u = download_url("53.0.0", feed, "");
            assert!(
                u.starts_with("https://github.com/ElnTsk/PS3Toolset/releases/download/v53/"),
                "a GitHub feed must use the release asset, got {u}"
            );
        }
    }

    /// The public feed lives in a different repository from the private one, so
    /// it must resolve its asset as a sibling. Getting this wrong sends every
    /// download at a release page in a repository the reader cannot see, which
    /// 404s for everyone - the update notice would appear and the install would
    /// never work.
    #[test]
    fn the_public_feed_resolves_its_asset_as_a_sibling() {
        let u = download_url("60.0.0", public_feed_url(), "");
        assert_eq!(
            u,
            "https://raw.githubusercontent.com/ElnTsk/ps3aio-feed/main/PS3-AIO-Rust_v60.exe"
        );
    }

    /// The default feed is public and absolute. A LAN address here would work on
    /// exactly one machine, which is the bug this replaced.
    #[test]
    fn the_default_feed_is_public_and_not_a_lan_address() {
        assert!(default_feed_url().starts_with("https://"), "{}", default_feed_url());
        assert!(
            !default_feed_url().contains("192.168.") && !default_feed_url().contains("127.0.0.1"),
            "the compiled default must be reachable by anyone: {}",
            default_feed_url()
        );
        assert!(default_feed_url().ends_with("version.txt"));
    }

    /// The LAN mirror is a fallback, never the default, and it must be a
    /// different host or the fallback is the same request twice.
    #[test]
    fn the_lan_mirror_is_a_distinct_fallback() {
        assert_ne!(lan_feed_url(), default_feed_url());
        assert!(is_http_url(lan_feed_url()));
        let chain = feed_urls();
        assert_eq!(chain.first().map(String::as_str), Some(default_feed_url()));
        assert!(chain.contains(&lan_feed_url().to_string()));
    }

    /// A deliberate override must not fall through to the public feed. If it
    /// did, a harness pointed at a local server could silently update from the
    /// real host - the test would pass and prove nothing.
    #[test]
    fn an_explicit_override_is_the_only_feed_tried() {
        // feed_urls reads the environment, so this asserts the shape of the
        // contract rather than the environment: one entry, and it is the one
        // the caller named.
        std::env::set_var("PS3AIO_UPDATE_URL", "http://127.0.0.1:9999/version.txt");
        let chain = feed_urls();
        std::env::remove_var("PS3AIO_UPDATE_URL");
        assert_eq!(chain, vec!["http://127.0.0.1:9999/version.txt".to_string()]);
    }

    /// The sidebar names the host the next check reads. It has to be the bare
    /// host, not the URL, or it does not fit the column.
    #[test]
    fn the_displayed_feed_host_is_just_the_host() {
        assert_eq!(
            host_of(public_feed_url()),
            "raw.githubusercontent.com",
            "the public feed's host is what the sidebar should name"
        );
        assert_eq!(host_of("http://192.168.1.50:8099/version.txt"), "192.168.1.50");
        assert_eq!(host_of("http://127.0.0.1:8765/v.txt"), "127.0.0.1");
        assert_eq!(host_of("https://user:pw@h.invalid:8443/x"), "h.invalid");
        assert_eq!(host_of("not-a-url"), "not-a-url");
    }

    #[test]
    fn loopback_hosts_are_recognised_but_lan_and_public_are_not() {
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("127.1.2.3"));
        assert!(is_loopback("localhost"));
        assert!(is_loopback("::1"));
        assert!(is_loopback("[::1]"));
        assert!(!is_loopback("192.168.1.50"));
        assert!(!is_loopback("raw.githubusercontent.com"));
    }

    #[test]
    fn the_token_is_sent_only_to_the_private_repo() {
        assert!(url_is_private("https://api.github.com/repos/ElnTsk/PS3Toolset/releases/latest"));
        assert!(url_is_private("https://raw.githubusercontent.com/ElnTsk/PS3Toolset/main/dist/x.exe"));
        // The public feed and its assets, and the LAN mirror, must go out unauthenticated.
        assert!(!url_is_private(public_feed_url()));
        assert!(!url_is_private("https://raw.githubusercontent.com/ElnTsk/ps3aio-feed/main/PS3-AIO-Rust_v67.exe"));
        assert!(!url_is_private("http://192.168.1.50:8099/version.txt"));
    }

    /// The stock `dist/` fallback is a private-repository path. Offering it for a
    /// public feed costs a guaranteed 404 on every download.
    #[test]
    fn the_private_dist_fallback_is_not_offered_for_a_public_feed() {
        let urls = download_urls("60.0.0", public_feed_url(), "");
        assert!(
            !urls.iter().any(|u| u.contains("/dist/")),
            "a public feed must not offer the private dist/ path: {urls:?}"
        );
        assert_eq!(urls.len(), 1, "one candidate is enough here: {urls:?}");
    }

    #[cfg(windows)]
    #[test]
    fn url_split_handles_the_shapes_this_sees() {
        let (secure, host, path, port) = http::split("https://example.invalid/a/b.txt").unwrap();
        assert!(secure);
        assert_eq!(host, "example.invalid");
        assert_eq!(path, "/a/b.txt");
        assert_eq!(port, 443);

        let (secure, host, path, port) = http::split("http://h.invalid:8080").unwrap();
        assert!(!secure);
        assert_eq!(host, "h.invalid");
        assert_eq!(path, "/");
        assert_eq!(port, 8080);
    }

    /// The updater must not be a one-version special case. Every future release
    /// resolves from the version alone, with no per-release configuration.
    ///
    /// The tag and the asset carry the **major** only - `version=53.0.0` in the
    /// feed, `v53` tag, `PS3-AIO-Rust_v53.exe` asset - because that is what
    /// the release script actually publishes. Deriving from the three-part version
    /// builds a URL that 404s on every real release.
    #[test]
    fn the_download_url_is_derived_for_any_future_version() {
        for (feed, major) in [
            ("52.0.0", "52"),
            ("53.0.0", "53"),
            ("54.0.0", "54"),
            ("99.1.2", "99"),
            ("100.0.0", "100"),
            ("v61.0.0", "61"),
        ] {
            let u = download_url(feed, "", "");
            assert_eq!(
                u,
                format!("https://github.com/ElnTsk/PS3Toolset/releases/download/v{major}/PS3-AIO-Rust_v{major}.exe"),
                "feed version {feed} must resolve to the v{major} asset"
            );
            assert!(u.ends_with(".exe"));
            // No three-part version may leak into the path.
            assert!(!u.contains(".0.0"), "tag or asset kept the patch version: {u}");
        }
    }

    /// A feed whose `url` is a web page - which is what it is today - must not
    /// become the download target. That is the exact bug this guards.
    #[test]
    fn a_web_page_url_in_the_feed_is_not_used_as_the_download() {
        let u = download_url("53.0.0", "https://github.com/ElnTsk/PS3Toolset/releases/latest", "");
        assert!(
            u.ends_with("PS3-AIO-Rust_v53.exe"),
            "a releases/latest page is not a download: {u}"
        );
    }

    /// Two real locations, because a release has two shapes: an attached asset
    /// when a token could publish, and the exe committed into `dist/` when it
    /// could not. An updater that knows only one of them breaks the first time
    /// the other happens.
    #[test]
    fn every_real_location_for_an_image_is_offered() {
        let urls = download_urls("53.0.0", "https://github.com/ElnTsk/PS3Toolset/releases/latest", "");
        assert_eq!(urls.len(), 2, "release asset plus dist/: {urls:?}");
        assert!(urls[0].contains("/releases/download/v53/"));
        assert!(urls[1].contains("/raw/main/dist/PS3-AIO-Rust_v53.exe"));
    }

    /// An explicit .exe does win, which is how the harness points at a local
    /// server and how a mirror would be used.
    #[test]
    fn an_explicit_exe_url_overrides_the_derived_one() {
        let local = "http://127.0.0.1:8765/PS3-AIO-Rust_v53.exe";
        assert_eq!(download_url("53.0.0", local, ""), local);
        // The fallback (the feed's own location) is honoured the same way.
        let fallback = "http://127.0.0.1:8766/next.exe";
        assert_eq!(download_url("53.0.0", "", fallback), fallback);
        // Case should not matter.
        let upper = "http://h/x.EXE";
        assert_eq!(download_url("53.0.0", upper, ""), upper);
        // And an explicit override must not drag GitHub fallbacks in behind it.
        assert_eq!(download_urls("53.0.0", local, ""), vec![local.to_string()]);
    }

    /// The whole point: a feed naming any newer version produces a downloadable
    /// target. This is the end-to-end shape the gate hands to the updater.
    #[test]
    fn any_newer_feed_version_produces_a_downloadable_target() {
        let current = "52.0.0";
        for (future, major) in [("53.0.0", "53"), ("60.0.0", "60"), ("120.0.0", "120")] {
            let body = format!("version={future}\nnotes=test\n");
            match evaluate(&body, current, "https://fallback") {
                Status::Outdated { latest, url, .. } => {
                    assert_eq!(latest, future);
                    assert!(
                        url.ends_with(&format!("PS3-AIO-Rust_v{major}.exe")),
                        "feed naming {future} must yield the v{major} exe, got {url}"
                    );
                }
                other => panic!("expected Outdated for {future}, got {other:?}"),
            }
        }
    }

    /// And an older or equal feed must not produce a download at all.
    #[test]
    fn a_feed_that_is_not_newer_offers_nothing_to_download() {
        for same in ["52.0.0", "51.0.0", "9.0.0"] {
            let body = format!("version={same}\n");
            assert!(!evaluate(&body, "52.0.0", "x").blocks(), "{same} must not block");
        }
    }

    #[cfg(windows)]
    #[test]
    fn url_split_refuses_other_schemes() {
        assert!(http::split("file:///c:/x").is_err());
        assert!(http::split("ftp://h/x").is_err());
        assert!(http::split("https://").is_err());
    }

    /// A rejected credential and a dead network both fail open, so nothing in
    /// the tool's behaviour distinguishes them. Only the note does. If this ever
    /// regresses, a dead token goes back to being invisible.
    #[test]
    fn a_rejected_credential_is_told_apart_from_a_dead_network() {
        for code in ["HTTP 401", "HTTP 403", "HTTP 404"] {
            let s = Status::Unreachable(code.to_string());
            assert!(credential_rejected(&s), "{code} should read as a credential");
            let note = failure_reason(&s).expect("a rejected credential gets a note");
            assert!(note.contains(code), "the note names the status: {note}");
        }

        // Offline, DNS failure, timeout: not the credential's fault, and a note
        // would be noise on a laptop with no wifi.
        for msg in ["no response", "read failed", "timed out", "connection refused"] {
            let s = Status::Unreachable(msg.to_string());
            assert!(!credential_rejected(&s), "{msg} is not a credential problem");
            assert!(failure_reason(&s).is_none());
        }

        // Neither state that can actually answer gets a note.
        assert!(failure_reason(&Status::Checking).is_none());
        assert!(failure_reason(&Status::Current { latest: "52.0.0".into() }).is_none());
    }

    /// The note must never turn into a second blocking path. A dead token means
    /// the tools run, always.
    #[test]
    fn a_rejected_credential_still_leaves_the_tools_usable() {
        let s = Status::Unreachable("HTTP 403".to_string());
        assert!(!s.blocks());
        assert!(failure_reason(&s).is_some());
    }
}
