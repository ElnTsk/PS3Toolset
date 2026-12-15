# PS3 All-in-One Toolset

One Windows executable. 93 PS3 tools in a single window. No install, no runtime,
no console window.

Originally built by **Aldostools (Aldo Vargas)** as a bundle of separate VB6
executables. This is a native Rust port: every tool runs in-process, in one
binary, with the same control order and the same labels.

```
PS3-AIO-Rust_v1.exe    6.4 MB    one file, no dependencies
```


## Download

Grab the newest `.exe` from [`dist/`](dist/), or from the
[Releases](../../releases) page. It runs as-is. `dist/SHA256.txt` holds the hash.
Release notes are in [`CHANGELOG.md`](CHANGELOG.md).

You do not have to come back here for updates. The toolset reads a version feed
on launch, and if that feed names a newer build it installs it itself: download,
verify, swap, relaunch. It closes, reopens on the new build, and opens the
release notes so you can see it worked. There is a **Check for updates** line at
the bottom of the sidebar if you want to ask right now.

That check **fails open**. Offline, behind a broken proxy, with the feed host
switched off - every tool works normally. Only a positive "there is a newer
build" answer can block anything, and the updater is not a licence check: it
cannot lock you out of the tools you already have.


## What is in it

| group | tools |
|---|---|
| Package | PS3 Package GUI, PKG Viewer, PKG ContentID, PBP Packer/Unpacker, EDAT inspector and decrypt, RAP/KLic, PSN Liberator |
| EBOOT | Eboot Info, Eboot Resigner, Eboot String Patcher, Self Decrypt, Make Fself, Compare ELF, SFO Editor, Symbol Reader |
| Disc | ISO Builder, ISO Inspector, ISO Extract, PSISO Split/Join, genPS3ISO, Disc SFB Editor, PSARC |
| Console | FTP Client, NET Server, mmRAS Client/Server, Registry Editor, Get Console ID, Game Updates, Cheat Editor |
| Media | PS1 Mem Card Manager, PS2 Classics Crypt, BD Emulator, Cover Uploader, LastGame Customizer |
| Hex | Built-in hex editor with typed find, live inspector, and editable ASCII column |

Every tool is native. Where the original needed an external helper, the helper is
in the binary. Where a path genuinely cannot be implemented, it returns an error
saying so rather than pretending.


## Build

Needs the `stable-x86_64-pc-windows-gnu` toolchain. No MSVC, no vendored SDK.

```powershell
cargo build --release
# target\release\ps3_aio.exe
```

The icon is embedded by `build.rs` through `windres`, which ships with MinGW.
If it is missing the build still succeeds - it just warns and produces an
icon-less binary.

Tests:

```powershell
cargo test --release --bin ps3_aio
```


## The update feed

The shipped exe reads a plain-text manifest on launch:

```
version=1.0.0-beta
notes=One line shown under the notice.
```

`key=value`, `#` for comments. Plain text rather than JSON on purpose: the only
writer is a human editing one file, and a stray comma in JSON kills the gate
silently.

The download address is derived from the feed's own location rather than
hardcoded, so the updater works for every future version without a code change:
a feed naming `1.0.5` asks for `PS3-AIO-Rust_v1.exe` from the same place it read
the manifest.

`version.txt` in this repository is the source of truth. A test enforces that it
matches the `version` field in `Cargo.toml` - one behind means the previous build
is never told about the new one, one ahead means this build blocks itself on
launch, and both failures are silent.

Three ways to point a build somewhere else, highest priority first:

1. `PS3AIO_UPDATE_URL` environment variable
2. `update_source.txt` beside the exe - one line, the feed URL
3. the compiled-in default


## What the updater checks before installing

A download that installs a broken image is worse than no updater at all, so:

- `Content-Length` against the bytes actually received
- an `MZ` header
- the PE subsystem must be **2 (GUI)** - a console build is refused, so a black
  console window can never be reintroduced by an update
- size floor and ceiling: 512 KiB to 128 MiB

The swap is done by a detached helper that waits for the process to exit, because
Windows will not let a running image overwrite itself but will let it be renamed:

```
move exe     -> exe.ps3aio-old
move staging -> exe
start exe
del exe.ps3aio-old
```

**Rename aside, never delete first.** Delete-then-move has a window where the
toolset does not exist; if the move then fails - antivirus, a volume error, a
permission the delete did not need - there is nothing left. Renaming keeps the
original recoverable and the script rolls back on a failed move.


## Credentials

There are none. Nothing in the shipped exe can read or write this repository, and
nothing in it is a secret. The feed is a public file read over HTTPS.

`PS3AIO_UPDATE_TOKEN` is honoured if set at build time, for pointing a build at a
feed that needs one. A build made without it is the normal case.


## Credits

Built on the work of a lot of people. The full list is in the toolset itself
under **All credits...**, read out of the readme that shipped with each original
tool.

- **Aldostools (Aldo Vargas)** - the original PS3 AIO Toolset
- **naehrwert** - scetool
- **flatz** - NP local license handling, pfdtool, sfopatcher, ps2classic
- **MAGiC333X** - KLicence brute-force tool
- **ps3dev-net** - ps2classic, reverse engineering base
- **szczuru** - PSP2PS3, with modifications by aldostools
- **Pink1, arnold, zecoxao, tpu, doobz** - PSP2PS3 contributions
- **gingerbread (PS3HAX)** - cheats database
- **CaptainCPS-X** - PS1 title list format
- **Dlazzirb** - Diablo 3 save tool
- **Graf, glevand, naehrwert, flatz** - PS3 HDD Reader
- **Brunestud, RipCord, DeLiGHT, Hykem, eslab, Skiller, SchillauI** - PSN Liberator
- **ElonTusk** - the Rust port and the native tools

If your name belongs here and is not, open an issue with the tool and I will add
it.
