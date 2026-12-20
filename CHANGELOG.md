# Changelog

Versions follow `MAJOR.MINOR.PATCH`, with `-beta` on a build that has not been
through a release cycle yet. `version.txt` is the shipped truth; the feed the
toolset reads names the same string.

## v1.0.5-beta

Themes for the whole window and twelve interface languages.

- Settings has three tabs: General, Language and Credits. Credits stays on the
  far right.
- Language tab: English (default), Espanol (Espana), Espanol (Mexico),
  Portugues (Brasil), Portugues (Portugal), Nederlands, Norsk, Svenska, Dansk,
  Chinese, Japanese and Korean. Applies immediately and is saved to
  `%APPDATA%\PS3AIO\language.txt`. Tool names, panel controls and tool output
  stay in English.
- Themes now repaint the whole shell - page, sidebar, cards, inputs, buttons,
  borders and the output console - not only the accent. Text stays white and
  tool Launch buttons keep their own colours.
- Nine new darker hues: Navy, Teal, Emerald, Crimson, Amber, Royal, Magenta,
  Bronze, Indigo; plus AMOLED with pure black surfaces and a silver accent.
- CJK glyphs are read from the Windows font folder at runtime; nothing extra is
  embedded in the exe.

## v1.0.4-beta

Drop a file and the tool runs.

- Dropping a file or folder onto a tool fills the first empty input and starts
  the tool, the same way the Run button would. A one-file job is one drag
  instead of a drag and a click.
- One shot: the drop arms a single run, so a tool that is still working is never
  re-entered by a stale drop. A tool that cannot start yet - a missing console
  key, a second input still empty - reports it in the output box exactly as the
  button would.
- Pages whose own buttons do the work keep the old behaviour. The drop fills the
  box and waits, because `Extract`, `Save` and `Connect` mean different things
  and a drop cannot say which one it wants.
- The drop panel says which of the two a page does, so the release is never a
  surprise.

## v1.0.3-beta

A label is no longer allowed to be cut off.

- The label column is measured from the widest label on the page instead of
  being a fixed 148 px strip, so a long label is written out rather than run
  through with an ellipsis. The two save-data tools carry a sixty-seven
  character label and were the ones showing it.
- The column grows up to half the row and no further, so a short form stays
  compact and an entry box always keeps its own half.
- Inputs still start on one vertical edge and labels still end on the colon, so
  a form reads as a table; the column now fits the page instead of the page
  bending around the column.
- The drag-and-drop target is centred in the space left under the controls,
  holding its 22 px gap from whatever is above it.

## v1.0.2-beta

File types register, scan and repair. A double-click opens the right tool.

- Install extensions points all fifteen PS3 file types at this toolset - PKG,
  SELF, SPRX, ELF, SFO, PUP, ISO, PSARC, EDAT, SDAT, RAP, RIF, PFD, save patch
  scripts and the toolset's own job files.
- Scan folder checks all fifteen against where the exe sits now and repoints the
  ones still naming an old path. Nothing stale means nothing written, so it is
  safe to click whenever. Move or copy the exe and the same button reads Fix
  paths.
- Remove restores whatever handler each type had before the toolset took it, and
  deletes every key it wrote.
- Per-user only: no admin prompt, no machine-wide keys.
- The old Default apps button is gone. It only opened a Windows settings page and
  did nothing the buttons above do not do directly.
- Double-click a PKG and the PKG Viewer opens on its own, filling the window - no
  sidebar, no category tree, no update gate. The slim bar along the top says
  `PS3 All-in-One` and holds one button back to the full toolset.
- The drag-and-drop target sits in the empty space under a tool's controls
  instead of a banner across the top, so a page is no longer pushed down to say
  something you only read once. It holds a gap from whatever is above it, so it
  never sits flush against the output box, and it is centred in the space that
  is left, so a two-field page does not leave it pinned to the top of a mostly
  empty window.
- A scan never takes a default handler. Only Install extensions does that, and
  only when you press it.
- Every tool opens with its own name in the header, so a page with no hand-built
  panel no longer opens as a bare form with nothing on top of it.
- Labels sit in one column and every input starts at the same place, so a form
  reads as a table instead of a ragged staircase.
- The browse buttons are quiet now. One filled button per page, and it is the
  one that does the work. Clear output sits at the far right and only appears
  when there is something to clear.
- The output box says No output yet while it is empty, and a list says Nothing
  loaded yet, so a blank area is never ambiguous.
- The header is one line - PS3, the tool name, and what the tool does - instead
  of a title block three rows tall.

## v1.0.1-beta

Drag and drop, and the Eboot Decrypter writes an ELF.

- Drop a file anywhere on the window and it fills the open tool's input - no
  browse dialog. A folder goes to a folder field. Drop on the Eboot Editor and
  the file opens in the hex view; drop on the PARAM.SFO editor and it loads.
  With nothing open, a drop opens the Eboot Editor on that file.
- Holding a file over the window shows what releasing it will do.
- Eboot Decrypter: the output is named `.ELF` instead of `EBOOT.BIN`, and the
  Output row shows that name before you press Decrypt.
- Eboot Decrypter: the input picker accepts `EBOOT.BIN`. It was filtering for
  `.ELF` only, so the file the page exists to open was hidden.
- File pickers whose caption names several types now offer all of them, and an
  `EBOOT` field defaults to `.bin`.

## v1.0.0-beta

First release of the native toolset.

```
PS3-AIO-Rust_v1.exe    6,743,040 bytes
SHA256  82571CBF38308E6E7BDEAA7348E26220C6991DF2482B7BC737F3C49D9C4C00BE
```

**93 tools in one window.** Every tool that ran as a separate executable in the
original bundle now runs in-process, in a single window, with no console and no
redistributable runtime.

- **Package** - PS3 Package GUI, PKG Viewer, PKG ContentID, PBP Packer and
  Unpacker, EDAT inspector and decrypt, RAP/KLic, PSN Liberator.
- **EBOOT** - Eboot Info, Eboot Resigner, Eboot String Patcher, Self Decrypt,
  Make Fself, Compare ELF, SFO Editor, Symbol Reader.
- **Disc** - ISO Builder, ISO Inspector, ISO Extract, PSISO Split/Join,
  genPS3ISO, Disc SFB Editor, PSARC.
- **Console** - FTP Client, NET Server, mmRAS Client and Server, Registry
  Editor, Get Console ID, Game Updates, Cheat Editor.
- **Media** - PS1 Mem Card Manager, PS2 Classics Crypt, BD Emulator, Cover
  Uploader, LastGame Customizer.
- **Hex** - built-in editor with typed find, live inspector, editable ASCII
  column.

**Self-updating.** The toolset reads `version.txt` on launch. If that file names
a newer build it downloads it, checks the length, the `MZ` header, the PE
subsystem and the size floor and ceiling, then swaps itself in through a
detached helper and relaunches. The check fails open - offline, behind a broken
proxy, or with an unreachable feed, every tool works normally.

**Rename, never delete first.** The swap moves the running exe aside rather than
deleting it, so a failed move rolls back. Delete-then-move has a window where
the toolset does not exist on disk.

**Window title** reads `PS3 All-in-One Toolset v1.0.0 Beta`. The version label
keeps every numeric component, so a future `1.0.1` shows as `1.0.1` and not as
`1.0`.

Verified before the tag was cut: 255 tests passing, 93 tools registered, PE
subsystem 2 (GUI - no console window), machine type `0x8664`. A string sweep of
the release binary and of every published text file for local paths, LAN
addresses, usernames and token shapes came back clean.
