// Generated from the original toolset's control dumps.
// Do not hand-edit — rerun the generator instead.

use crate::panels::{Item, PanelSpec};
use crate::panels::Item::*;

// -- BdEmu Partition Tool (BdEmuPartitionTool.exe) --
pub fn panel_bdemu_partition_tool() -> PanelSpec {
    PanelSpec {
        title: "BdEmu Partition Tool",
        subtitle: "Inspect the emulated BD partition",
        items: vec![
            Button("Refresh"),
            Entry { label: "Qrives:", id: "e8", def: "" },
            List { id: "e6", height: 420.0, rows: &[] },
            Entry { label: "", id: "e1", def: "" },
            Button("Remove Last Slot"),
            Row(vec![Button("Change BDEMU Size"), Button("Change Size"), Combo { label: "Change Size", id: "m3", opts: &["0.5 GiB", "1.0 GiB", "1.5 GiB", "2.0 GiB", "2.5 GiB", "3.0 GiB", "3.5 GiB", "4.0 GiB", "4.4 GiB", "5.0 GiB", "5.5 GiB", "6.0 GiB", "6.5 GiB", "7.0 GiB", "7.5 GiB", "8.0 GiB", "8.0 GiB", "8.5 GiB", "9.0 GiB", "10.0 GiB", "10.5 GiB", "11.0 GiB", "11.5 GiB", "12.0 GiB", "12.5 GiB", "13.0 GiB", "13.5 GiB", "14.0 GiB", "14.5 GiB", "15.0 GiB", "15.5 GiB", "16.0 GiB"] }, Button("Add Slot")]),
        ],
    }
}

// -- Create PS3_EXTRA (Create_PS3_EXTRA.exe) --
pub fn panel_create_ps3_extra() -> PanelSpec {
    PanelSpec {
        title: "Create PS3_EXTRA",
        subtitle: "Build a PS3_EXTRA folder",
        items: vec![
            Button("Refresh"),
            Entry { label: "", id: "e6", def: "" },
            Col(vec![Col(vec![List { id: "e0", height: 420.0, rows: &[] }, List { id: "e4", height: 394.0, rows: &[] }, List { id: "e3", height: 160.0, rows: &["PS3_UPDATE", "PS3_CONTENT", "PS3_GAME\\PKGDIR"] }, Button("Start >")])]),
        ],
    }
}

// -- Game Settings (GameSettingsManager.exe) --
pub fn panel_game_settings() -> PanelSpec {
    PanelSpec {
        title: "Game Settings",
        subtitle: "Per-game multiMAN flags",
        items: vec![
            Path { label: "Games Folder:", id: "e6", save: false, def: "I:\\GAMES\\" },
            Row(vec![List { id: "e7", height: 420.0, rows: &[] }, Col(vec![Entry { label: "Title:", id: "e4", def: "" }, Combo { label: "Type:", id: "m16", opts: &["DISC", "HDD", "USB"] }, Row(vec![Col(vec![Check { label: "Direct Boot:", id: "c15" }, Check { label: "BD Mirror:", id: "c14" }, Check { label: "USB Patch:", id: "c13" }, Check { label: "Favorite:", id: "c12" }, Check { label: "Ext. Game Data:", id: "c11" }, Check { label: "Is PS3:", id: "c10" }, Check { label: "Is Locked:", id: "c9" }, Check { label: "Is Protected:", id: "c8" }, Button("Default Settings")]), List { id: "e17", height: 285.0, rows: &["OTHER", "ACTION", "ADVENTURE", "FAMILY", "FIGHTING", "PARTY", "PLATFORM", "PUZZLE", "ROLEPLAY", "RACING", "SHOOTER", "SIM", "SPORTS", "STRATEGY", "TRIVIA", "3D"] }]), Combo { label: "", id: "m0", opts: &["List All Games", "Favorites Only", "Non-Favorites", "BD Mirror Only", "Non-BD Mirror", "Direct Boot", "Non-Direct Boot", "External Game Data", "Non-Ext. Game Data", "USB Patch Games", "Non-USB Patch Games", "OTHER", "ACTION", "ADVENTURE", "FAMILY", "FIGHTING", "PARTY", "PLATFORM", "PUZZLE", "ROLEPLAY", "RACING", "SHOOTER", "SIM", "SPORTS", "STRATEGY", "TRIVIA", "3D", "DISC", "HDD", "USB"] }, Button("Save")])]),
        ],
    }
}

// -- Get Console ID (GetConsoleID.exe) --
pub fn panel_get_console_id() -> PanelSpec {
    PanelSpec {
        title: "Get Console ID",
        subtitle: "Read the console id",
        items: vec![
            Entry { label: "Console", id: "e2", def: "" },
            Entry { label: "FID:", id: "e1", def: "" },
            Check { label: "Add Separators", id: "c0" },
        ],
    }
}

// -- Get Symbols (GetSymbols.exe) --
pub fn panel_get_symbols() -> PanelSpec {
    PanelSpec {
        title: "Get Symbols",
        subtitle: "Dump symbols from a firmware",
        items: vec![
            Group { title: "Target (Unknown Symbols)", items: vec![Row(vec![Combo { label: "Erosion:", id: "m12", opts: &["4_81", "4_80", "4_78", "4_76", "4_75", "4_70", "4_66", "4_65", "4_60", "4_55", "4_53", "4_50", "4_46", "4_41", "4_40", "4_31", "4_30", "4_25", "4_21", "4_20", "3_55", "3_41"] }, Combo { label: "Search within:", id: "m10", opts: &["10000", "C000", "8000", "4000", "2000", "1000", "800", "400", "0"] }, Combo { label: "Min bytes:", id: "m11", opts: &["40", "36", "32", "28", "24", "20", "16", "12", "8", "4"] }]),
                Entry { label: "lv2_kernel.elf:", id: "e13", def: "" },
                Entry { label: "Output File:", id: "e14", def: "" }] },
            Row(vec![Combo { label: "", id: "m6", opts: &["TOC", "SYSCALL_TABLE", "HVSC", "NEW_POKE", "CEX", "DEX", "psc6 // lv2_peek", "psc7 // lv2_poke", "psc8 // lv2_lv1_peek / remapper (hermes)", "psc9 // lv2_lv1_poke", "psc10 // lv2_lv1_call", "psc11", "psc35 // Remapper PL3", "psc36 // Remapper Hermes", "psc200 // Run_Payload/sys_dbg_read_process_memory", "psc201 // Alloc / sys_dbg_write_process_memory", "psc202 // Free", "psc203 // lv2_peek CCAPI", "psc204 // lv2_poke CCAPI", "psc383 // sys_game_get_temperature", "psc386 // sys_set_leds", "psc389 // sys_sm_set_fan_policy", "psc409 // sys_sm_get_fan_policy", "psc811 // HVSC", "psc813 // new poke", "psc838 // umount", "SC6", "SC7", "SC8", "SC9", "SC10", "SC36"] }, Button("Get Symbol >")]),
            BigEntry { id: "e4", height: 103.0 },
            Entry { label: "", id: "e5", def: "" },
            BigEntry { id: "e3", height: 110.0 },
            Group { title: "Source (Known Symbols)", items: vec![Combo { label: "symbols.h:", id: "m16", opts: &["symbols_446.h", "symbols_446cobra.h", "symbols_465.h", "symbols_465dex.h", "symbols_465_cobra.h", "symbols_466.h", "symbols_466dex_cobra.h", "symbols_466_cobra.h", "symbols_470.h", "symbols_470dex_cobra.h", "symbols_470_cobra.h", "symbols_470_eid_rootkey.h", "symbols_475.h", "symbols_475D_cobra.h", "symbols_475_cobra.h", "symbols_476.h", "symbols_476D.h", "symbols_476D_cobra.h", "symbols_476_cobra.h", "symbols_478.h", "symbols_478D.h", "symbols_478D_cobra.h", "symbols_478_cobra.h", "symbols_480.h", "symbols_480D.h", "symbols_480_cobra.h", "symbols_480_prxloader.h", "symbols_481.h", "symbols_481_cobra.h", "symbols_481_prxloader.h", "symbols_4_81_cobra.h"] },
                Entry { label: "lv2_kernel.elf:", id: "e17", def: "" }] },
            Button("Get Symbols >"),
            Check { label: "Interactive Mode", id: "c7" },
        ],
    }
}

// -- PS1 Mem Card Manager (MemManager.exe) --
pub fn panel_ps1_mem_card_manager() -> PanelSpec {
    PanelSpec {
        title: "PS1 Mem Card Manager",
        subtitle: "Manage PS1 memory card images",
        items: vec![
            Path { label: "", id: "e7", save: false, def: "" },
            List { id: "e8", height: 227.0, rows: &[] },
            Row(vec![Button("New"), Button("Delete")]),
            Button("Save As..."),
            Button("8"),
        ],
    }
}

// -- PKG ContentID (PKG_ContentID.exe) --
pub fn panel_pkg_contentid() -> PanelSpec {
    PanelSpec {
        title: "PKG ContentID",
        subtitle: "Read the content id from a package",
        items: vec![
            Entry { label: "", id: "e1", def: "" },
            Path { label: "Select a PKG file...", id: "e5", save: false, def: "" },
            Entry { label: "", id: "e8", def: "" },
            Check { label: "Add Separators", id: "c0" },
            BigEntry { id: "e9", height: 62.0 },
            BigEntry { id: "e2", height: 300.0 },
            Row(vec![Button("Open"), Button("Extract")]),
            Button("Close"),
        ],
    }
}

// -- PS2 Classics Crypt (PS2Classics_GUI.exe) --
pub fn panel_ps2_classics_crypt() -> PanelSpec {
    PanelSpec {
        title: "PS2 Classics Crypt",
        subtitle: "Convert PS2 games to PS2 Classics",
        items: vec![
            Radio { label: "Make PKG", id: "r17", group: "g0" },
            Row(vec![Radio { label: "Decrypt", id: "r35", group: "g0" }, Radio { label: "Encrypt", id: "r36", group: "g0" }]),
            Button("Options"),
            Row(vec![Radio { label: "Manual", id: "r9", group: "g0" }, Check { label: "Ask where to save the output file", id: "c3" }]),
            Entry { label: "", id: "e42", def: "" },
            Radio { label: "PS2ISO folder", id: "r12", group: "g0" },
            Entry { label: "", id: "e20", def: "" },
            Button("PARAM.SFO"),
            Row(vec![Radio { label: "Package File", id: "r11", group: "g0" }, Check { label: "Ask before make PKG", id: "c6" }, Check { label: "Auto Rename PKG", id: "c2" }]),
            Button("Content ID:"),
            Group { title: "Image Type", items: vec![Radio { label: "DVD", id: "r32", group: "g29" },
                Radio { label: "CD", id: "r31", group: "g29" },
                Button("Add LIMG Sector")] },
            Group { title: "Target", items: vec![Radio { label: "CEX", id: "r27", group: "g26" },
                Radio { label: "DEX", id: "r28", group: "g26" },
                Button("Encrypt VMC")] },
            Entry { label: "", id: "e40", def: "" },
            Entry { label: "DEX", id: "e7", def: "" },
            Button("Klicensee:"),
            Path { label: "", id: "e22", save: false, def: "" },
            Row(vec![BigEntry { id: "e33", height: 159.0 }, Col(vec![Check { label: "Shell Integration", id: "c5" }, Check { label: "Show output file when finish", id: "c4" }, Check { label: "Check if there is free space  if file system accepts the output file", id: "c1" }])]),
            Button("Decrypt >"),
            Button("< Back"),
            Row(vec![Button("< Back"), Button("Make PKG...")]),
        ],
    }
}

// -- Registry Editor (PS3 Registry Editor.exe) --
pub fn panel_registry_editor() -> PanelSpec {
    PanelSpec {
        title: "Registry Editor",
        subtitle: "Read the PS3 registry",
        items: vec![
            Col(vec![List { id: "e0", height: 420.0, rows: &[] }, List { id: "e13", height: 420.0, rows: &[] }, Entry { label: "", id: "e14", def: "" }, Entry { label: "Value:", id: "e11", def: "" }, Entry { label: "Data Size:", id: "e10", def: "" }, Combo { label: "Data Type:", id: "m9", opts: &["Binary", "Integer", "String"] }, Entry { label: "Checksum", id: "e8", def: "" }, Entry { label: "Flash:", id: "e7", def: "" }, Entry { label: "Data Offset:", id: "e6", def: "" }, Entry { label: "Key Offset:", id: "e5", def: "" }, Entry { label: "Header", id: "e3", def: "" }, Entry { label: "", id: "e1", def: "" }, BigEntry { id: "e2", height: 70.0 }, Button("Modify")]),
        ],
    }
}

// -- Web Debugger (PS3 Web Debuger.exe) --
pub fn panel_web_debugger() -> PanelSpec {
    PanelSpec {
        title: "Web Debugger",
        subtitle: "Send web commands to a PS3",
        items: vec![
            Row(vec![Entry { label: "", id: "e13", def: "" }, Combo { label: "", id: "m12", opts: &["lv1", "lv2"] }, Entry { label: "lv2", id: "e11", def: "" }, Check { label: "Poke:", id: "c17" }, Entry { label: "lv2", id: "e1", def: "" }, Entry { label: "", id: "e4", def: "" }]),
        ],
    }
}

// -- Cover Uploader (PS3CoverUploader.exe) --
pub fn panel_cover_uploader() -> PanelSpec {
    PanelSpec {
        title: "Cover Uploader",
        subtitle: "Upload cover art to the PS3",
        items: vec![
            Entry { label: "", id: "e4", def: "" },
            Combo { label: "", id: "m7", opts: &["PS3", "Retro (PS2)", "Retro (PSX)"] },
            Entry { label: "", id: "e6", def: "" },
            Combo { label: "", id: "m5", opts: &["/dev_hdd0/game/BLES80608/USRDIR/covers/", "/dev_hdd0/game/BLES80608/USRDIR/covers_retro/psx", "/dev_hdd0/game/IRISMAN00/USRDIR/covers/", "/dev_hdd0/GAMES/covers/", "/dev_hdd0/GAMEZ/covers/"] },
            Group { title: "Options", items: vec![Check { label: "Upper Case", id: "c3" },
                Check { label: "Enable FTP", id: "c1" },
                Check { label: "Auto Upload", id: "c2" }] },
            Button("Upload >"),
        ],
    }
}

// -- FTP Data Sync (PS3FtpDataSync.exe) --
pub fn panel_ftp_data_sync() -> PanelSpec {
    PanelSpec {
        title: "FTP Data Sync",
        subtitle: "Sync folders over FTP",
        items: vec![
            Row(vec![Entry { label: "PS3 IP Address:", id: "e9", def: "" }, Path { label: "Backup to:", id: "e12", save: false, def: "" }]),
            Col(vec![Col(vec![Split { left: vec![List { id: "e4", height: 417.0, rows: &[] }], right: vec![List { id: "e3", height: 417.0, rows: &[] }] }, BigEntry { id: "e7", height: 300.0 }])]),
            Button("Sync >"),
            Row(vec![Radio { label: "PS3", id: "r2", group: "g0" }, Radio { label: "Local", id: "r1", group: "g0" }]),
        ],
    }
}

// -- PS3 Package GUI (PS3PKG_GUI.exe) --
pub fn panel_ps3_package_gui() -> PanelSpec {
    PanelSpec {
        title: "PS3 Package GUI",
        subtitle: "Browse, inspect and extract a PS3 PKG",
        items: vec![
            Button("Extract >"),
            Combo { label: "0 of 0 item (0 bytes)", id: "m8", opts: &["All Files", "EBOOT / SELF / SPRX / EDAT / SFO", "Pictures", "PARAM.SFO", "EBOOT.BIN", "*.SELF", "*.SPRX", "*.EDAT", "*.SDAT", "*.DDS", "TROPHY.TRP"] },
            Split { left: vec![List { id: "e1", height: 420.0, rows: &[] }], right: vec![List { id: "e2", height: 420.0, rows: &[] }] },
        ],
    }
}

// -- Web Temp Monitor (PS3WebTemp.exe) --
pub fn panel_web_temp_monitor() -> PanelSpec {
    PanelSpec {
        title: "Web Temp Monitor",
        subtitle: "Poll console temperature",
        items: vec![
            Entry { label: "PS3 IP:", id: "e2", def: "10.0.0.8" },
            Button("Connect >"),
        ],
    }
}

// -- Disc SFB Editor (PS3_DISC_SFB_edit.exe) --
pub fn panel_disc_sfb_editor() -> PanelSpec {
    PanelSpec {
        title: "Disc SFB Editor",
        subtitle: "Edit the PS3_DISC.SFB descriptor",
        items: vec![
            Path { label: "Select a PS3_DISC.SFB file...", id: "e1", save: false, def: "" },
            BigEntry { id: "e4", height: 61.0 },
            Button("Save"),
            Button("Close"),
        ],
    }
}

// -- File Splitter (PS3_File_Splitter.exe) --
pub fn panel_file_splitter() -> PanelSpec {
    PanelSpec {
        title: "File Splitter",
        subtitle: "Split files to the FAT32 4 GB limit",
        items: vec![
            Entry { label: "", id: "e7", def: "" },
            Entry { label: "", id: "e5", def: "" },
            Row(vec![Combo { label: "split Size:", id: "m2", opts: &["4 GB", "3 GB", "2 GB", "1 GB"] }, Combo { label: "Split Extension:", id: "m1", opts: &[".666", ".part", ".part00", ".###", ".##", ".#", ".000", ".00", ".0"] }, Check { label: "Ask if want to delete source", id: "c0" }]),
            BigEntry { id: "e3", height: 177.0 },
            Button("Split >"),
            Button("Close"),
        ],
    }
}

// -- FTP Client (PS3_Ftp_Client.exe) --
pub fn panel_ftp_client() -> PanelSpec {
    PanelSpec {
        title: "FTP Client",
        subtitle: "Transfer files to and from the PS3",
        items: vec![
            Entry { label: "", id: "e5", def: "" },
            Entry { label: "FTP Client", id: "e10", def: "" },
            Entry { label: "", id: "e6", def: "" },
            Row(vec![Entry { label: "Server:", id: "e11", def: "" }, Combo { label: "user:", id: "m12", opts: &["root", "anonymous"] }, Entry { label: "user:", id: "e13", def: "root" }, Button("Connect >")]),
            Row(vec![Entry { label: "", id: "e20", def: "" }, Button("Options")]),
            Col(vec![Col(vec![List { id: "e4", height: 366.0, rows: &[] }, List { id: "e16", height: 366.0, rows: &[] }, List { id: "e15", height: 366.0, rows: &[] }, BigEntry { id: "e17", height: 300.0 }])]),
        ],
    }
}

// -- Game Integrity (PS3_Game_Integrity.exe) --
pub fn panel_game_integrity() -> PanelSpec {
    PanelSpec {
        title: "Game Integrity",
        subtitle: "Verify game files",
        items: vec![
            Check { label: "Hash File per Folder", id: "c1" },
            Entry { label: "", id: "e5", def: "" },
            BigEntry { id: "e3", height: 252.0 },
            Row(vec![Combo { label: "", id: "m2", opts: &["MD5", "SHA-1", "CRC32", "PKG SHA-1"] }, Button("Verify >"), Button("Close")]),
            Check { label: "Include Size", id: "c0" },
        ],
    }
}

// -- Games Database (PS3_Games_Database.exe) --
pub fn panel_games_database() -> PanelSpec {
    PanelSpec {
        title: "Games Database",
        subtitle: "Browse the games database",
        items: vec![
            BigEntry { id: "e4", height: 65.0 },
            Entry { label: "", id: "e7", def: "" },
            Row(vec![Entry { label: "", id: "e9", def: "" }, Button("Add Games...")]),
            Row(vec![Entry { label: "", id: "e8", def: "" }, Combo { label: "", id: "m3", opts: &["All Contents", "PSN", "DLC", "GAME", "DEMO", "DEMO (C00)", "KEY", "FIX", "UPDATE", "PS1", "PS2", "PS3", "PS4", "PSP", "PSVITA", "MINI", "NEOGEO", "PCENGINE", "SAVEDATA", "AVATAR", "THEME", "MOVIE", "MUSIC", "PICTURE", "TRAILER", "COMIC", "BETA", "FIRMWARE", "HOMEBREW", "TOOL", "PC", "OTHER"] }, Button("Save")]),
            Col(vec![Col(vec![List { id: "e1", height: 420.0, rows: &[] }, List { id: "e10", height: 420.0, rows: &[] }])]),
        ],
    }
}

// -- NET Server (PS3_NET_Server.exe) --
pub fn panel_net_server() -> PanelSpec {
    PanelSpec {
        title: "NET Server",
        subtitle: "Serve games over the network",
        items: vec![
            Entry { label: "", id: "e5", def: "" },
            Row(vec![Entry { label: "", id: "e8", def: "" }, Entry { label: "", id: "e19", def: "38008" }]),
            Button("Start >"),
            Row(vec![Radio { label: "Share 1", id: "r18", group: "g0" }, Radio { label: "Share 2", id: "r17", group: "g0" }, Radio { label: "Share 3", id: "r16", group: "g0" }, Radio { label: "Share 4", id: "r15", group: "g0" }, Radio { label: "Share 5", id: "r14", group: "g0" }, Radio { label: "Share 6", id: "r13", group: "g0" }, Radio { label: "Share 7", id: "r12", group: "g0" }, Radio { label: "Share 8", id: "r11", group: "g0" }, Radio { label: "Share 9", id: "r10", group: "g0" }, Radio { label: "Share 10", id: "r9", group: "g0" }]),
            List { id: "e4", height: 391.0, rows: &[] },
        ],
    }
}

// -- PSISO Tool (PSISO_Tool_GUI.exe) --
pub fn panel_psiso_tool() -> PanelSpec {
    PanelSpec {
        title: "PSISO Tool",
        subtitle: "Split and join ISO images",
        items: vec![
            Row(vec![Combo { label: "", id: "m4", opts: &["PS1", "PS2", "PS3", "PSP"] }, Path { label: "PS3", id: "e2", save: false, def: "" }, Button("Patch")]),
            BigEntry { id: "e3", height: 300.0 },
        ],
    }
}

// -- HDD Hex Viewer (Ps3HddHexViewer.exe) --
pub fn panel_hdd_hex_viewer() -> PanelSpec {
    PanelSpec {
        title: "HDD Hex Viewer",
        subtitle: "Hex view a PS3 hard disk image",
        items: vec![
            Entry { label: "Sector:", id: "e6", def: "0000000000" },
            Row(vec![BigEntry { id: "e2", height: 300.0 }, BigEntry { id: "e3", height: 300.0 }]),
        ],
    }
}

// -- RetroXMB Creator (RetroXMB_Creator.exe) --
pub fn panel_retroxmb_creator() -> PanelSpec {
    PanelSpec {
        title: "RetroXMB Creator",
        subtitle: "Build a retro XMB entry",
        items: vec![
            Combo { label: "", id: "m1", opts: &["Skin - 01.png", "Skin - 02.png", "Skin - 03.png", "Skin - 04.png", "Skin - 05.png", "Skin - 06.png", "Skin - 07.png", "Skin - 08.png", "Skin - 09.png", "Skin - 10.png", "Skin - 11.png", "Skin - Atari 2600.png", "Skin - Doom 2.png", "Skin - Doom.png", "Skin - DOS.png", "Skin - FBA.png", "Skin - FDS.png", "Skin - Game Gear.png", "Skin - Gameboy (Micro).png", "Skin - Gameboy Color.png", "Skin - Gameboy.png", "Skin - GBA SP.png", "Skin - GBA.png", "Skin - Genesis.png", "Skin - LUA.png", "Skin - MAME.png", "Skin - Mega CD.png", "Skin - Mega Drive.png", "Skin - NeoGeo + Controller.png", "Skin - NeoGeo.png", "Skin - NES (Famicom).png", "Skin - NES.png"] },
            Combo { label: "", id: "m13", opts: &["/dev_hdd0/game/SSNE10000/USRDIR/cores/", "/dev_hdd0/game/SSNE10000/USRDIR/cores/RetroXMB/1.0.0.2/", "/dev_hdd0/game/SSNE10000/USRDIR/cores/RetroXMB/1.0.0.3/"] },
            Row(vec![Combo { label: "", id: "m14", opts: &["SSNE10000", "RETRO0000"] }, Check { label: "XMB In-Game Disabled", id: "c10" }]),
            Row(vec![Check { label: "Rewind Enabled: Granulity:", id: "c9" }, Combo { label: "Rewind Enabled: Granulity:", id: "m8", opts: &["10", "9", "8", "7", "6", "5", "4", "3", "2", "1"] }]),
            Check { label: "Aspect Ratio 4:3", id: "c7" },
            Button("Core Options..."),
            Check { label: "Rename PKG", id: "c5" },
            Combo { label: "", id: "m6", opts: &["xsai/super-2xsai.cg", "bicubic/bicubic-fast.cg", "anti-aliasing/fxaa-edge-detect.cg", "hqx/hq2x.cg", "hqx/hq4x.cg", "anti-aliasing/advanced-aa.cg", "anti-aliasing/fx-aa.cg", "anti-aliasing/fxaa-edge-detect.cg", "anti-aliasing/reverse-aa.cg", "auto-box/box-max.cg", "auto-box/sharpen-lighter-box.cg", "bicubic/bicubic-fast.cg", "bicubic/bicubic-normal.cg", "bicubic/bicubic-sharp.cg", "bicubic/bicubic-sharper.cg", "borders/aspect", "borders/centered", "borders/left-portrait", "borders/aspect/border-aspect.cg", "borders/centered/fbo-scale-1x.cg", "borders/centered/fbo-scale-2x.cg", "borders/centered/fbo-scale-4x.cg", "borders/centered/non-fbo.cg", "borders/centered/water-non-fbo.cg", "borders/centered/water-scale-1x.cg", "borders/centered/water-scale-2x.cg", "borders/centered/water-scale-4x.cg", "borders/left-portrait/non-fbo.cg", "borders/left-portrait/scale-1x.cg", "borders/left-portrait/scale-2x.cg", "borders/left-portrait/scale-4x.cg", "cgp/2xbr-reverse-aa.cgp"] },
            Row(vec![Radio { label: "Settings", id: "r4", group: "g0" }, Radio { label: "Skins", id: "r3", group: "g0" }]),
            Button("Save"),
            Button("Cancel"),
        ],
    }
}

// -- XMB XML Generator (XML_Generator_for_XMBPD.exe) --
pub fn panel_xmb_xml_generator() -> PanelSpec {
    PanelSpec {
        title: "XMB XML Generator",
        subtitle: "Generate XMB XML entries",
        items: vec![
            Path { label: "", id: "e5", save: false, def: "" },
            Entry { label: "", id: "e4", def: "" },
            List { id: "e1", height: 160.0, rows: &[] },
            Row(vec![Check { label: "Add Line Break", id: "c3" }, Check { label: "Add Author Placeholder", id: "c2" }, Check { label: "Sorted", id: "c0" }]),
            Button("Save >"),
        ],
    }
}

// -- genPS3ISO GUI (genPS3ISO_GUI.exe) --
pub fn panel_genps3iso_gui() -> PanelSpec {
    PanelSpec {
        title: "genPS3ISO GUI",
        subtitle: "Build an ISO from a game folder",
        items: vec![
            Row(vec![Entry { label: "", id: "e5", def: "" }, Button("Convert >")]),
            Row(vec![Path { label: "", id: "e3", save: false, def: "" }, Check { label: "Dry", id: "c1" }]),
            Check { label: "Save As", id: "c7" },
            Check { label: "Split ISO", id: "c8" },
            Check { label: "Show ISO", id: "c6" },
        ],
    }
}

// -- lastGAME Customizer (lastGAME_Customizer.exe) --
pub fn panel_lastgame_customizer() -> PanelSpec {
    PanelSpec {
        title: "lastGAME Customizer",
        subtitle: "Create PKG files that mount games",
        items: vec![
            Row(vec![Combo { label: "Item Type:", id: "m22", opts: &["1=PS3 GAME", "2=AVCHD/BD", "13=PSX ISO", "14=PS2 ISO", "15=PSP ISO", "16=PSP CSO", "32=PS3 ISO", "33=DVD ISO", "34=BDM ISO"] }, Button("Clear")]),
            Combo { label: "Launch from Device:", id: "m21", opts: &["/dev_hdd0", "/dev_hdd1", "/dev_usb000", "/dev_usb001", "/dev_usb002", "/dev_usb003", "/dev_usb004", "/dev_usb005", "/dev_usb006", "/dev_usb007", "/dev_bdvd", "/dev_ps2disc", "/app_home", "/dev_ms", "/dev_sd", "/dev_cf", "/dev_flash", "/dev_flash1", "/dev_flash2", "/dev_blind", "/net_host", "/net_host0", "/net_host1", "/net_host2", "/net_host3", "/net_host4", "/net_host5", "/net_host6", "/net_host7", "/net_host8", "/net_host9"] },
            Entry { label: "Path of SELF to run:", id: "e20", def: "" },
            Entry { label: "Path of game folder:", id: "e18", def: "" },
            Row(vec![Entry { label: "Title", id: "e24", def: "" }, Entry { label: "package Title ID:", id: "e0", def: "" }]),
            Entry { label: "Title / Description:", id: "e23", def: "" },
            Row(vec![Check { label: "Add TitleID", id: "c5" }, Check { label: "Add Mode", id: "c4" }, Check { label: "Add Device", id: "c3" }]),
            Entry { label: "Path for ICONQ.PNG:", id: "e16", def: "" },
            Entry { label: "Path for PICI.PNG:", id: "e7", def: "" },
            Combo { label: "BD Mirror Mode:", id: "m1", opts: &["(Use current value in PS3GAME.INI)", "0 = Normal", "1 = BD Mirror Enabled"] },
            Combo { label: "", id: "m13", opts: &["0 = Normal Load (Start from Disc icon)", "1 = Direct Boot on 3.55", "2 = Direct Boot on 3.41"] },
            Combo { label: "", id: "m14", opts: &["0 = none", "1 = 3.41 USB Patch Mode"] },
            Entry { label: "", id: "e12", def: "" },
            Entry { label: "", id: "e11", def: "" },
            Combo { label: "", id: "m2", opts: &["LastPlay [IRISMAN]", "lastGAME 14.0 (requires multiMAN 04.20.00+ for PS1)"] },
            Button("Make >"),
        ],
    }
}

// -- mmRAS Client (mmRAS.exe) --
pub fn panel_mmras_client() -> PanelSpec {
    PanelSpec {
        title: "mmRAS Client",
        subtitle: "Remote access client",
        items: vec![
            Row(vec![Entry { label: "ES3:", id: "e3", def: "" }, Entry { label: "Part:", id: "e6", def: "38008" }, Button("Connect >"), Combo { label: "Quality:", id: "m1", opts: &["100", "90", "80", "70", "60", "50", "40", "30", "20", "10"] }, Combo { label: "Quality:", id: "m0", opts: &["1280x720", "960x540", "Maximized"] }]),
            Button("?"),
            Entry { label: "", id: "e8", def: "" },
        ],
    }
}

// -- mmTM Theme Install (mmTM_GUI.exe) --
pub fn panel_mmtm_theme_install() -> PanelSpec {
    PanelSpec {
        title: "mmTM Theme Install",
        subtitle: "Install multiMAN themes",
        items: vec![
            Row(vec![Radio { label: "Unpack THM", id: "r11", group: "g0" }, Radio { label: "Pack THM", id: "r10", group: "g0" }]),
            Radio { label: "Verify THM Folder", id: "r9", group: "g0" },
            Entry { label: "", id: "e1", def: "" },
            Entry { label: "", id: "e2", def: "" },
            BigEntry { id: "e6", height: 232.0 },
            Button("Close"),
            Button("Extract >"),
        ],
    }
}

// -- PS3 HDD Browser (ps3_hdd_gui.exe) --
pub fn panel_ps3_hdd_browser() -> PanelSpec {
    PanelSpec {
        title: "PS3 HDD Browser",
        subtitle: "Browse a PS3 hard disk image",
        items: vec![
            Row(vec![Combo { label: "", id: "m2", opts: &["dev_hdd0", "dev_hdd1"] }, Combo { label: "", id: "m6", opts: &["/"] }]),
            Row(vec![List { id: "e1", height: 420.0, rows: &[] }, List { id: "e4", height: 420.0, rows: &[] }]),
        ],
    }
}

pub fn generated_panel_for(tool_name: &str) -> Option<PanelSpec> {
    match tool_name {
        "BdEmu Partition Tool" => Some(panel_bdemu_partition_tool()),
        "Create PS3_EXTRA" => Some(panel_create_ps3_extra()),
        "Game Settings" => Some(panel_game_settings()),
        "Get Console ID" => Some(panel_get_console_id()),
        "Get Symbols" => Some(panel_get_symbols()),
        "PS1 Mem Card Manager" => Some(panel_ps1_mem_card_manager()),
        "PKG ContentID" => Some(panel_pkg_contentid()),
        "PS2 Classics Crypt" => Some(panel_ps2_classics_crypt()),
        "Registry Editor" => Some(panel_registry_editor()),
        "Web Debugger" => Some(panel_web_debugger()),
        "Cover Uploader" => Some(panel_cover_uploader()),
        "FTP Data Sync" => Some(panel_ftp_data_sync()),
        "PS3 Package GUI" => Some(panel_ps3_package_gui()),
        "Web Temp Monitor" => Some(panel_web_temp_monitor()),
        "Disc SFB Editor" => Some(panel_disc_sfb_editor()),
        "File Splitter" => Some(panel_file_splitter()),
        "FTP Client" => Some(panel_ftp_client()),
        "Game Integrity" => Some(panel_game_integrity()),
        "Games Database" => Some(panel_games_database()),
        "NET Server" => Some(panel_net_server()),
        "PSISO Tool" => Some(panel_psiso_tool()),
        "HDD Hex Viewer" => Some(panel_hdd_hex_viewer()),
        "RetroXMB Creator" => Some(panel_retroxmb_creator()),
        "XMB XML Generator" => Some(panel_xmb_xml_generator()),
        "genPS3ISO GUI" => Some(panel_genps3iso_gui()),
        "lastGAME Customizer" => Some(panel_lastgame_customizer()),
        "mmRAS Client" => Some(panel_mmras_client()),
        "mmTM Theme Install" => Some(panel_mmtm_theme_install()),
        "PS3 HDD Browser" => Some(panel_ps3_hdd_browser()),
        _ => None,
    }
}
