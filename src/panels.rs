// â”€â”€ Original-look tool panels â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
//
// Each ported tool keeps the layout of the exe it replaces: same control
// order, same labels, same grouping. A panel is a data table, not code â€”
// transcribe the original's control list and the renderer draws it.

use crate::ps3lib;
use std::collections::HashMap;
use std::path::Path as FsPath;

pub enum Item {
    Row(Vec<Item>),
    Col(Vec<Item>),
    Label(&'static str),
    /// Right-aligned label on the left, text field on the right.
    Entry { label: &'static str, id: &'static str, def: &'static str },
    /// As `Entry`, but the field runs to the panel edge instead of stopping at
    /// the standard field width. For values that are known to be long - a
    /// 36-character content ID, a title ID plus version - so nothing is typed
    /// into a box that hides its own tail.
    WideEntry { label: &'static str, id: &'static str, def: &'static str },
    /// Label, combo box, optional trailing browse button.
    Combo { label: &'static str, id: &'static str, opts: &'static [&'static str] },
    /// Label, text field, optional trailing browse button.
    ///
    /// `def` is what the original VB tool had in the box before anything was
    /// picked - Game Settings opens on `I:\GAMES\`, not on an empty field. Empty
    /// for the majority of paths, which the originals left blank.
    Path { label: &'static str, id: &'static str, save: bool, def: &'static str },
    Check { label: &'static str, id: &'static str },
    /// Radio set: `group` ties the buttons together.
    Radio { label: &'static str, id: &'static str, group: &'static str },
    BigEntry { id: &'static str, height: f32 },
    Button(&'static str),
    /// Framed result area â€” mirrors the list/tree panes the VB tools use.
    List { id: &'static str, height: f32, rows: &'static [&'static str] },
    /// Side-by-side panes, left/right.
    Split { left: Vec<Item>, right: Vec<Item> },
    Space(f32),
    Group { title: &'static str, items: Vec<Item> },
}

pub struct PanelSpec {
    pub title: &'static str,
    pub subtitle: &'static str,
    pub items: Vec<Item>,
}

use Item::*;

pub struct PanelState {
    pub text: HashMap<&'static str, String>,
    pub flags: HashMap<&'static str, bool>,
    pub radio: HashMap<&'static str, String>,
    pub pressed: Option<&'static str>,
}

impl PanelState {
    pub fn new() -> Self {
        Self {
            text: HashMap::new(),
            flags: HashMap::new(),
            radio: HashMap::new(),
            pressed: None,
        }
    }

    /// A panel opens with the first button of every radio group lit, the way
    /// a VB option button with `Value = True` does.
    pub fn seeded(spec: &PanelSpec) -> Self {
        let mut st = Self::new();
        fn walk(items: &[Item], st: &mut PanelState) {
            for it in items {
                match it {
                    Item::Radio { id, group, .. } => {
                        st.radio.entry(*group).or_insert_with(|| id.to_string());
                    }
                    Item::Row(v) | Item::Col(v) => walk(v, st),
                    Item::Group { items, .. } => walk(items, st),
                    Item::Split { left, right } => {
                        walk(left, st);
                        walk(right, st);
                    }
                    _ => {}
                }
            }
        }
        walk(&spec.items, &mut st);
        st
    }

    pub fn text_of(&self, id: &str) -> &str {
        self.text.get(id).map(|s| s.as_str()).unwrap_or("")
    }

    pub fn flag(&self, id: &str) -> bool {
        *self.flags.get(id).unwrap_or(&false)
    }

    pub fn set_text(&mut self, id: &'static str, v: &str) {
        self.text.insert(id, v.to_string());
    }

    pub fn set_flag(&mut self, id: &'static str, v: bool) {
        self.flags.insert(id, v);
    }

    pub fn radio_of(&self, group: &str) -> &str {
        self.radio.get(group).map(|s| s.as_str()).unwrap_or("")
    }
}

const LABEL_W: f32 = 150.0;
const FIELD_W: f32 = 330.0;

// One caption column per panel, so every box on the form starts on the same x.
// VB right-aligns captions into a fixed label column; sizing each caption to
// its own text - what this used to do - left every field starting at a
// different x, which is what makes a form look hand-scattered.
//
// `show_panel` measures the widest caption in the spec and writes it here
// before drawing; anything drawn outside a panel sees 0.0 and falls back to
// per-caption sizing. Single-threaded UI, so a thread-local is enough.
thread_local! {
    static CAP_COL: std::cell::Cell<f32> = const { std::cell::Cell::new(0.0) };
    // Set while a frame's children are drawn. The originals stretch a framed
    // group's fields across the whole frame, so a field inside one takes the
    // available width instead of stopping at FIELD_W.
    static IN_GROUP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn cap_column() -> f32 {
    CAP_COL.with(|c| c.get())
}

fn in_group() -> bool {
    IN_GROUP.with(|c| c.get())
}

/// Widest caption in the spec, clamped to the label column. Walks every
/// container because a frame's captions must use the same column as the
/// rows outside it, otherwise the form lines up in patches.
///
/// The clamp is against the *available* width, not a fixed 150 px: the VB
/// originals carry captions like "PSN Game(s) Unlock-Package Directory:" which
/// need ~250 px, and squeezing them into a fixed column pushes the text off the
/// left edge of the panel instead of making the column wider.
fn max_caption_w(items: &[Item], avail: f32) -> f32 {
    fn walk(item: &Item, acc: &mut f32) {
        match item {
            Item::Entry { label, .. }
            | Item::WideEntry { label, .. }
            | Item::Combo { label, .. }
            | Item::Path { label, .. } => {
                *acc = acc.max(label.chars().count() as f32 * 6.6 + 12.0);
            }
            Item::Row(v) | Item::Col(v) => {
                for it in v {
                    walk(it, acc);
                }
            }
            Item::Group { items, .. } => {
                for it in items {
                    walk(it, acc);
                }
            }
            _ => {}
        }
    }
    let mut w = 0.0f32;
    for it in items {
        walk(it, &mut w);
    }
    w.max(60.0).min((avail * 0.45).max(60.0))
}

/// Approximate pixel width of a caption column, same formula `cap_width`
/// uses, so a control's natural width can be measured without a `Ui`.
fn cap_w_static(label: &str) -> f32 {
    if label.is_empty() {
        return 0.0;
    }
    let col = cap_column();
    if col > 0.0 {
        return col;
    }
    (label.chars().count() as f32 * 6.6 + 12.0).max(60.0).min(LABEL_W)
}

/// Width a control wants before anything gets stretched or wrapped. Used to
/// keep framed `Group`s from being squeezed to a sliver when a row is short
/// on space - egui clips a frame to whatever is left on the line, which turns
/// a caption into one letter per line.
fn item_natural_w(item: &Item) -> f32 {
    match item {
        Item::Check { label, .. } | Item::Radio { label, .. } => {
            label.chars().count() as f32 * 6.4 + 34.0
        }
        Item::Label(t) => t.chars().count() as f32 * 6.4 + 8.0,
        Item::Button(_) => 118.0,
        Item::Entry { label, .. } | Item::Combo { label, .. } => {
            cap_w_static(label) + 8.0 + 180.0
        }
        Item::WideEntry { label, .. } => cap_w_static(label) + 8.0 + 320.0,
        Item::Path { label, .. } => cap_w_static(label) + 8.0 + 180.0 + 36.0,
        Item::BigEntry { .. } => 220.0,
        Item::Space(h) => *h,
        Item::Group { title, items } => {
            let inner = items.iter().map(item_natural_w).fold(0.0f32, f32::max);
            inner.max(title.chars().count() as f32 * 6.2 + 12.0) + 24.0
        }
        Item::Row(v) if !v.is_empty() => {
            v.iter().map(item_natural_w).sum::<f32>() + 10.0 * (v.len() - 1) as f32
        }
        Item::Col(v) => v.iter().map(item_natural_w).fold(0.0f32, f32::max),
        Item::List { .. } => 220.0,
        Item::Split { .. } => 420.0,
        Item::Row(_) => 0.0,
    }
}

/// Draw a caption only when the original form drew one: an unlabelled control
/// keeps the whole row instead of a blank gap the width of a label.
fn cap_width(ui: &egui::Ui, label: &str) -> f32 {
    if label.is_empty() {
        return 0.0;
    }
    // VB right-aligns captions in a label column so every field in a group
    // starts on the same x. `show_panel` already set the column to the widest
    // caption on this panel; clamp it again only when the panel is narrower
    // than the column, so the field never gets squeezed to nothing.
    let col = cap_column();
    if col > 0.0 {
        return col.min((ui.available_width() * 0.45).max(40.0));
    }
    let natural = label.chars().count() as f32 * 6.6 + 12.0;
    natural
        .max(60.0)
        .min(LABEL_W)
        .min((ui.available_width() * 0.45).max(40.0))
}

fn caption(ui: &mut egui::Ui, label: &str) {
    if label.is_empty() {
        return;
    }
    let w = cap_width(ui, label);
    ui.allocate_ui_with_layout(
        egui::vec2(w, 20.0),
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            ui.label(
                egui::RichText::new(label)
                    .color(egui::Color32::from_rgb(203, 213, 225))
                    .size(12.0),
            );
        },
    );
    ui.add_space(4.0);
}

fn draw_item(ui: &mut egui::Ui, item: &Item, st: &mut PanelState) {
    draw_item_w(ui, item, st, None);
}

/// The extensions a path caption is asking for.
///
/// The original panels name their file types in the caption - `(*.pkg)`,
/// `(*.xml)` - and the rest name the thing in words, so both are read here. A
/// caption that names nothing stays empty rather than guessing, because a wrong
/// default extension is worse than none: it makes the dialog write
/// `save.iso` when the tool wanted `save.pkg`.
///
/// More than one extension is normal: "Input EBOOT / SELF / SPRX:" names three
/// kinds of file and the reader may hold any of them. Returning only the first
/// match used to filter that picker to `*.self`, which hid the EBOOT.BIN the
/// page exists to open; the first entry is still the dialog's default
/// extension for a Save.
fn path_exts(label: &str) -> Vec<&'static str> {
    const KNOWN: [&str; 12] = ["pkg", "iso", "pbp", "xml", "elf", "sfo", "self",
                               "sprx", "rif", "rap", "edat", "p3t"];
    let low = label.to_ascii_lowercase();
    let mut out: Vec<&'static str> = Vec::new();
    // A `*.ext` in the caption wins - it is the original's own answer.
    if let Some(at) = low.find("*.") {
        let rest = &low[at + 2..];
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        let cand = &rest[..end];
        if let Some(k) = KNOWN.iter().find(|k| **k == cand) {
            out.push(k);
        }
    }
    if out.is_empty() {
        // "EBOOT" names the file, not the extension: an EBOOT that has not been
        // decrypted is a .bin, and that is the file the decrypter wants.
        if low.contains("eboot") {
            out.push("bin");
        }
        for k in KNOWN {
            if !out.contains(&k) && low.contains(k) {
                out.push(k);
            }
        }
    }
    out
}

/// True when the caption names a folder, so the picker should be a folder
/// picker. A caption that offers either - "Source File or Folder:" - is not a
/// folder caption: picking a folder there would lose the file case.
fn wants_folder(label: &str) -> bool {
    let low = label.to_ascii_lowercase();
    if low.contains(" or ") {
        return false;
    }
    low.contains("folder") || low.contains("director") || low.trim_end_matches(':').ends_with("dir")
}

/// Give a saved path the extension the tool expects when the typed name did not
/// carry one. A name that already has an extension is left exactly as typed -
/// the reader may know better than the caption.
pub(crate) fn ensure_ext(path: std::path::PathBuf, ext: &str) -> std::path::PathBuf {
    if path.extension().is_some() {
        return path;
    }
    let mut s = path.into_os_string();
    s.push(".");
    s.push(ext);
    std::path::PathBuf::from(s)
}

/// `w_hint` is the width the parent row has budgeted for this control; `None`
/// means "take what this control normally takes".
/// A checkbox or radio drawn as one row: the box, the gap and the caption are a
/// single response, and the hit rect is padded outward a few pixels so a click
/// that lands just beside the box still registers. VB's originals behave the
/// same way - the label is part of the control.
fn check_row(
    ui: &mut egui::Ui,
    id: &str,
    label: &str,
    on: bool,
    radio: bool,
) -> bool {
    const BOX: f32 = 15.0;
    const GAP: f32 = 7.0;
    const ROW_H: f32 = 17.0;

    let font = egui::FontId::proportional(12.0);
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        font.clone(),
        egui::Color32::from_rgb(203, 213, 225),
    );
    let w = BOX + GAP + galley.size().x;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, ROW_H), egui::Sense::hover());

    // Pad the clickable area: 4 px horizontally, 3 px vertically. Rows are 21 px
    // apart, so the vertical pad cannot reach the next control.
    let hit = ui.interact(
        rect.expand2(egui::vec2(4.0, 1.5)),
        ui.id().with(("checkrow", id)),
        egui::Sense::click(),
    );
    if hit.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let painter = ui.painter();
    let box_rect = egui::Rect::from_center_size(
        egui::pos2(rect.min.x + BOX * 0.5, rect.center().y),
        egui::vec2(BOX, BOX),
    );
    let fill = if on {
        egui::Color32::from_rgb(37, 99, 235)
    } else {
        egui::Color32::from_rgb(30, 41, 59)
    };
    let stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(100, 116, 139));
    if radio {
        painter.circle_filled(box_rect.center(), BOX * 0.5, fill);
        painter.circle_stroke(box_rect.center(), BOX * 0.5, stroke);
        if on {
            painter.circle_filled(box_rect.center(), BOX * 0.26, egui::Color32::WHITE);
        }
    } else {
        painter.rect_filled(box_rect, 3.0, fill);
        painter.rect_stroke(box_rect, 3.0, stroke, egui::StrokeKind::Inside);
        if on {
            let c = box_rect.center();
            let s = BOX * 0.28;
            painter.add(egui::Shape::line(
                vec![
                    egui::pos2(c.x - s, c.y + 0.5),
                    egui::pos2(c.x - s * 0.25, c.y + s),
                    egui::pos2(c.x + s * 1.1, c.y - s),
                ],
                egui::Stroke::new(1.8, egui::Color32::WHITE),
            ));
        }
    }

    let text_color = if hit.hovered() {
        egui::Color32::WHITE
    } else {
        egui::Color32::from_rgb(203, 213, 225)
    };
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, text_color);
    let text_pos = egui::pos2(
        rect.min.x + BOX + GAP,
        rect.center().y - galley.size().y * 0.5,
    );
    ui.painter().galley(text_pos, galley, text_color);

    hit.clicked()
}

fn draw_item_w(ui: &mut egui::Ui, item: &Item, st: &mut PanelState, w_hint: Option<f32>) {
    match item {
        Item::Row(items) => {
            // A row made only of panes - columns, lists, splits - is a
            // side-by-side layout: each pane gets an equal slice. Anything else
            // keeps natural size (a label beside its field) and wraps when it
            // runs out of line.
            let pane_like = |it: &Item| {
                matches!(it, Item::Col(_) | Item::List { .. } | Item::Split { .. })
            };
            let n_panes = items.iter().filter(|it| pane_like(it)).count();
            let even = n_panes >= 2 && items.iter().all(pane_like);
            let wrap = !even;
            let body = |ui: &mut egui::Ui| {
                if even {
                    let gaps = (items.len().saturating_sub(1)) as f32 * 8.0;
                    let cell = ((ui.available_width() - gaps) / items.len() as f32).max(140.0);
                    for it in items {
                        ui.allocate_ui_with_layout(
                            egui::vec2(cell, 0.0),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_width(cell);
                                draw_item(ui, it, st);
                            },
                        );
                    }
                } else {
                    // No column split: give every flexible control the same
                    // slice of what the row has left, so a long path box
                    // cannot push the buttons behind it off the panel.
                    let fixed: f32 = items
                        .iter()
                        .map(|it| match it {
                            Item::Button(_) => 118.0,
                            Item::Label(l) => (l.chars().count() as f32 * 6.6).min(200.0) + 8.0,
                            Item::Check { label, .. } | Item::Radio { label, .. } => {
                                label.chars().count() as f32 * 6.6 + 34.0
                            }
                            Item::Space(h) => *h,
                            _ => 0.0,
                        })
                        .sum();
                    let flex = items
                        .iter()
                        .filter(|it| {
                            matches!(
                                it,
                                Item::Entry { .. }
                                    | Item::WideEntry { .. }
                                    | Item::Combo { .. }
                                    | Item::Path { .. }
                                    | Item::BigEntry { .. }
                            )
                        })
                        .count();
                    let gaps = (items.len().saturating_sub(1)) as f32 * 10.0 + 6.0;
                    // A lone big multi-line box beside a short control is
                    // greedy: it takes whatever the others leave, the way the
                    // original's text area sits next to a small drop-down.
                    let n_big = items
                        .iter()
                        .filter(|it| matches!(it, Item::BigEntry { .. }))
                        .count();
                    let greedy = n_big == 1 && flex >= 2 && fixed == 0.0;
                    // A one-line combo beside the big box is unlabelled, so it
                    // has to end where the caption column ends for the box to
                    // start on the same x as every other field. ComboBox
                    // reserves its arrow outside `width()`, and the row gap
                    // sits between, so the hint carries both.
                    let short_hint = cap_column() + 20.0;
                    let nat_others: f32 = if greedy {
                        let s: f32 = items
                            .iter()
                            .filter(|it| {
                                matches!(
                                    it,
                                    Item::Entry { .. } | Item::WideEntry { .. } | Item::Combo { .. } | Item::Path { .. }
                                )
                            })
                            .map(item_natural_w)
                            .sum();
                        s.max(short_hint)
                    } else {
                        0.0
                    };
                    let cell = if flex > 0 {
                        let spare = ui.available_width() - fixed - gaps - nat_others;
                        if greedy {
                            // One big box soaks up the whole remainder; the
                            // short controls beside it keep natural width.
                            spare.max(110.0)
                        } else {
                            (spare / flex as f32).max(110.0)
                        }
                    } else {
                        0.0
                    };
                    for it in items {
                        match it {
                            Item::Entry { .. }
                            | Item::WideEntry { .. }
                            | Item::Combo { .. }
                            | Item::Path { .. } => {
                                // Natural size when a big box is soaking up
                                // the rest of the line; equal share otherwise.
                                let hint = if greedy {
                                    short_hint
                                } else {
                                    cell
                                };
                                draw_item_w(ui, it, st, Some(hint))
                            }
                            Item::BigEntry { .. } => draw_item_w(ui, it, st, Some(cell)),
                            // A framed group in a wrapped row is allocated its
                            // natural width; egui then breaks the line before
                            // it rather than clipping the frame to the few
                            // pixels left over (which collapsed captions into
                            // one letter per line).
                            Item::Group { .. } => {
                                let row_w = ui.max_rect().width();
                                let nat = item_natural_w(it).min(row_w);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(nat, 0.0),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        ui.set_width(nat);
                                        draw_item(ui, it, st);
                                    },
                                );
                            }
                            _ => draw_item(ui, it, st),
                        }
                    }
                }
            };
            // A row that still does not fit wraps rather than clipping the last
            // control behind the window edge - but only when it really does not
            // fit. `horizontal_wrapped` re-lines an item whose real height
            // outruns the height it asked for, which dropped the second frame of
            // a two-frame row half a line lower than the first.
            let natural_total: f32 = items.iter().map(item_natural_w).sum::<f32>()
                + (items.len().saturating_sub(1)) as f32 * 10.0;
            if wrap && natural_total > ui.available_width() {
                ui.horizontal_wrapped(body);
            } else {
                ui.horizontal_top(body);
            }
        }
        Item::Col(items) => {
            ui.vertical(|ui| {
                for it in items {
                    draw_item(ui, it, st);
                }
            });
        }
        Item::Label(t) => {
            ui.label(egui::RichText::new(*t).color(egui::Color32::from_rgb(203, 213, 225)).size(12.0));
        }
        Item::Space(h) => {
            ui.add_space(*h);
        }
        Item::Entry { label, id, def } => {
            ui.horizontal(|ui| {
                let cw = cap_width(ui, label);
                caption(ui, label);
                let v = st.text.entry(*id).or_insert_with(|| def.to_string());
                let w = match w_hint {
                    Some(h) => (h - cw - 4.0).max(90.0),
                    None if in_group() => ui.available_width().max(90.0),
                    None => ui.available_width().min(FIELD_W).max(90.0),
                };
                ui.add_sized(
                    [w, 22.0],
                    egui::TextEdit::singleline(v).text_color(egui::Color32::WHITE),
                );
            });
        }
        Item::WideEntry { label, id, def } => {
            ui.horizontal(|ui| {
                let cw = cap_width(ui, label);
                caption(ui, label);
                let v = st.text.entry(*id).or_insert_with(|| def.to_string());
                // Same arithmetic as `Path` minus the browse button: the field
                // takes whatever the row has left, so a long value is fully
                // visible at any window width.
                let w = match w_hint {
                    Some(h) => (h - cw - 4.0).max(90.0),
                    None => ui.available_width().max(90.0),
                };
                ui.add_sized(
                    [w, 22.0],
                    egui::TextEdit::singleline(v).text_color(egui::Color32::WHITE),
                );
            });
        }
        Item::Combo { label, id, opts } => {
            ui.horizontal(|ui| {
                let cw = cap_width(ui, label);
                caption(ui, label);
                let cur = st.text.entry(*id).or_default();
                if cur.is_empty() {
                    if let Some(first) = opts.first() {
                        *cur = first.to_string();
                    }
                }
                let w = match w_hint {
                    // A ComboBox reserves its arrow button outside `width()`,
                    // so leave room for it or the last combo in a row clips.
                    Some(h) => (h - cw - 30.0).max(70.0),
                    None if in_group() => (ui.available_width() - 30.0).max(70.0),
                    None => ui.available_width().min(FIELD_W).max(90.0),
                };
                egui::ComboBox::from_id_salt(*id)
                    .width(w)
                    .selected_text(cur.as_str())
                    .show_ui(ui, |ui| {
                        for o in *opts {
                            ui.selectable_value(cur, o.to_string(), *o);
                        }
                    });
            });
        }
        Item::Path { label, id, save, def } => {
            ui.horizontal(|ui| {
                let cw = cap_width(ui, label);
                caption(ui, label);
                let v = st.text.entry(*id).or_default();
                // Seed from the original's default once, on first draw. After
                // that the entry belongs to the reader - re-seeding every frame
                // would overwrite whatever they typed.
                if v.is_empty() && !def.is_empty() {
                    *v = def.to_string();
                }
                // The browse box takes what is left of the row, so a row of
                // several controls never pushes the path off the panel.
                let w = match w_hint {
                    Some(h) => (h - cw - 40.0).max(90.0),
                    None => (ui.available_width() - 36.0).max(90.0),
                };
                ui.add_sized(
                    [w, 22.0],
                    egui::TextEdit::singleline(v).text_color(egui::Color32::WHITE),
                );
                if ui
                    .add_sized(
                        [30.0, 22.0],
                        egui::Button::new(
                            egui::RichText::new("...")
                                .color(egui::Color32::from_rgb(100, 116, 139))
                                .size(12.0),
                        )
                        .fill(egui::Color32::from_rgb(20, 29, 44))
                        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(38, 51, 71)))
                        .corner_radius(4),
                    )
                    .on_hover_text("Choose a file or folder")
                    .clicked()
                {
                    // The caption is the only thing this control knows about
                    // what it wants, so it decides the picker: a folder caption
                    // gets a folder picker, everything else gets a file picker
                    // filtered to the extension the caption names.
                    if wants_folder(label) {
                        if let Some(p) = rfd::FileDialog::new().pick_folder() {
                            *v = p.to_string_lossy().to_string();
                        }
                    } else {
                        let exts = path_exts(label);
                        let mut dlg = rfd::FileDialog::new();
                        if !exts.is_empty() {
                            let name = exts
                                .iter()
                                .map(|e| format!("*.{e}"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            dlg = dlg.add_filter(format!("{name} files"), &exts);
                        }
                        dlg = dlg.add_filter("All files", &["*"]);
                        let picked = if *save { dlg.save_file() } else { dlg.pick_file() };
                        if let Some(p) = picked {
                            // A Save dialog does not always append the default
                            // extension - the user can pick `All files`, and a
                            // typed name keeps whatever was typed. The tool then
                            // writes a file with no extension and the next step
                            // cannot find it, so it is fixed here, once.
                            let p = match (*save, exts.first().copied()) {
                                (true, Some(e)) => ensure_ext(p, e),
                                _ => p,
                            };
                            *v = p.to_string_lossy().to_string();
                        }
                    }
                }
            });
        }
        Item::Check { label, id } => {
            let on = st.flag(id);
            if check_row(ui, id, label, on, false) {
                st.flags.insert(*id, !on);
            }
        }
        Item::Radio { label, id, group } => {
            let sel = st.radio_of(group) == *id;
            if check_row(ui, id, label, sel, true) {
                st.radio.insert(*group, id.to_string());
            }
        }
        Item::BigEntry { id, height } => {
            let v = st.text.entry(*id).or_default();
            let w = w_hint.unwrap_or_else(|| ui.available_width().max(200.0));
            // Framed like the original's multi-line box: a plain TextEdit on
            // this dark theme reads as empty space, not as a field.
            egui::Frame::NONE
                .fill(egui::Color32::from_rgb(24, 33, 48))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(71, 85, 105)))
                .corner_radius(4)
                .inner_margin(egui::Margin::same(3))
                .show(ui, |ui| {
                    ui.add_sized(
                        [(w - 8.0).max(80.0), (*height - 8.0).max(24.0)],
                        egui::TextEdit::multiline(v)
                            .frame(false)
                            .text_color(egui::Color32::WHITE),
                    );
                });
        }
        Item::List { id, height, rows } => {
            egui::Frame::NONE
                .fill(egui::Color32::from_rgb(15, 23, 42))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(38, 51, 71)))
                .corner_radius(6)
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_height((*height).min(300.0));
                    let w = ui.available_width().max(120.0);
                    ui.set_min_width(w);
                    let txt = st.text.get(*id).cloned().unwrap_or_default();
                    egui::ScrollArea::vertical().id_salt(*id).show(ui, |ui| {
                        // A ScrollArea inherits the parent's layout direction;
                        // force a vertical list so rows never run inline.
                        ui.vertical(|ui| {
                            if !txt.is_empty() {
                                ui.label(
                                    egui::RichText::new(txt)
                                        .color(egui::Color32::from_rgb(203, 213, 225))
                                        .size(11.0)
                                        .monospace(),
                                );
                            } else if rows.is_empty() {
                                // An empty framed box is indistinguishable from
                                // a box that failed to load. One muted line says
                                // which it is.
                                ui.label(
                                    egui::RichText::new("Nothing loaded yet.")
                                        .color(egui::Color32::from_rgb(71, 85, 105))
                                        .size(11.0)
                                        .italics(),
                                );
                            } else {
                                for r in *rows {
                                    ui.label(
                                        egui::RichText::new(*r)
                                            .color(egui::Color32::from_rgb(203, 213, 225))
                                            .size(11.0),
                                    );
                                }
                            }
                        });
                    });
                });
        }
        Item::Split { left, right } => {
            ui.horizontal_top(|ui| {
                // The originals give the left pane a bit under half the form
                // (game list 42%, cover preview 45%), never a fixed pixel
                // width - so the split has to scale with the window.
                let lw = (ui.available_width() * 0.42).clamp(240.0, 470.0);
                ui.vertical(|ui| {
                    ui.set_width(lw);
                    for it in left {
                        draw_item(ui, it, st);
                    }
                });
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    for it in right {
                        draw_item(ui, it, st);
                    }
                });
            });
        }
        Item::Button(t) => {
            // An action button - the original's `Split >`, `Read Info >` - is
            // the one control on the page that does the work, so it is drawn in
            // the app's live colour. Everything else (`Close`, `About`) is a
            // secondary and stays quiet: two identical grey buttons made the
            // reader pick which one was the point.
            let primary = t.ends_with('>');
            let b = if primary {
                egui::Button::new(
                    egui::RichText::new(*t)
                        .color(egui::Color32::from_rgb(8, 13, 24))
                        .size(12.5)
                        .strong(),
                )
                .fill(egui::Color32::from_rgb(34, 211, 238))
                .stroke(egui::Stroke::NONE)
                .corner_radius(5)
            } else {
                egui::Button::new(
                    egui::RichText::new(*t)
                        .color(egui::Color32::from_rgb(148, 163, 184))
                        .size(12.5),
                )
                .fill(egui::Color32::from_rgb(22, 32, 48))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(45, 60, 82)))
                .corner_radius(5)
            };
            if ui.add_sized([primary.then_some(116.0).unwrap_or(96.0), 27.0], b).clicked() {
                st.pressed = Some(t);
            }
        }
        Item::Group { title, items } => {
            // A frame spans the form (or its slice of a row) and its fields
            // stretch with it, the way the originals' frames do.
            let span = ui.available_width().max(120.0);
            egui::Frame::NONE
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(71, 85, 105)))
                .corner_radius(4)
                .inner_margin(egui::Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.set_min_width((span - 18.0).max(80.0));
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(*title)
                                .color(egui::Color32::from_rgb(148, 163, 184))
                                .size(11.0),
                        )
                        .truncate(),
                    );
                    ui.add_space(2.0);
                    let prev = IN_GROUP.with(|c| c.replace(true));
                    for it in items {
                        draw_item(ui, it, st);
                    }
                    IN_GROUP.with(|c| c.set(prev));
                });
        }
    }
}

/// Walk a panel in draw order and pull out its inputs, split the same way
/// `ToolRunner::run` splits fields: text args in order, then bool args.
/// Text and bool queues are separate so a checkbox placed mid-form cannot
/// shift the argument positions of the text fields behind it.
/// Every browse-box (`Item::Path`) in a panel, in the order it is drawn, as
/// `(id, caption, save, default)`. Drag and drop walks this list so a dropped
/// path can land in a box that no `FieldDef` names - the panel is what the
/// reader sees, so the panel is what decides which box is the empty one.
pub fn path_items(spec: &PanelSpec) -> Vec<(&'static str, &'static str, bool, &'static str)> {
    let mut out: Vec<(&'static str, &'static str, bool, &'static str)> = Vec::new();
    fn walk(items: &[Item], out: &mut Vec<(&'static str, &'static str, bool, &'static str)>) {
        for it in items {
            match it {
                Item::Row(v) | Item::Col(v) => walk(v, out),
                Item::Group { items, .. } => walk(items, out),
                Item::Split { left, right } => {
                    walk(left, out);
                    walk(right, out);
                }
                Item::Path { label, id, save, def } => out.push((id, label, *save, def)),
                _ => {}
            }
        }
    }
    walk(&spec.items, &mut out);
    out
}

/// True when a caption asks for a folder. The picker and the drop router must
/// agree on this, or a folder is offered a box that only takes a file.
pub fn label_wants_folder(label: &str) -> bool {
    wants_folder(label)
}

/// Every text-carrying control in a panel, in the order `collect_values`
/// pushes them, paired with the label the original form drew. Kept for the
/// `panel_binding_report -v` pass that authors `panel_bindings`.
#[allow(dead_code)]
pub fn text_items(spec: &PanelSpec) -> Vec<(&'static str, &'static str)> {
    let mut out: Vec<(&'static str, &'static str)> = Vec::new();
    fn walk(items: &[Item], out: &mut Vec<(&'static str, &'static str)>) {
        for it in items {
            match it {
                Item::Row(v) | Item::Col(v) => walk(v, out),
                Item::Group { items, .. } => walk(items, out),
                Item::Split { left, right } => {
                    walk(left, out);
                    walk(right, out);
                }
                Item::Entry { label, id, .. }
                | Item::WideEntry { label, id, .. }
                | Item::Path { label, id, .. }
                | Item::Combo { label, id, .. } => out.push((label, id)),
                Item::BigEntry { id, .. } => out.push(("", id)),
                _ => {}
            }
        }
    }
    walk(&spec.items, &mut out);
    out
}

pub fn collect_values(spec: &PanelSpec, st: &PanelState) -> (Vec<String>, Vec<bool>) {
    let mut texts = Vec::new();
    let mut bools = Vec::new();
    fn walk(items: &[Item], st: &PanelState, texts: &mut Vec<String>, bools: &mut Vec<bool>) {
        for it in items {
            match it {
                Item::Row(v) | Item::Col(v) => walk(v, st, texts, bools),
                Item::Group { items, .. } => walk(items, st, texts, bools),
                Item::Split { left, right } => {
                    walk(left, st, texts, bools);
                    walk(right, st, texts, bools);
                }
                Item::Entry { id, .. }
                | Item::WideEntry { id, .. }
                | Item::Path { id, .. }
                | Item::BigEntry { id, .. } => texts.push(st.text_of(id).to_string()),
                Item::Combo { id, .. } => texts.push(st.text_of(id).to_string()),
                Item::Check { id, .. } => bools.push(st.flag(id)),
                Item::Radio { id, group, .. } => {
                    bools.push(st.radio_of(group) == *id);
                }
                _ => {}
            }
        }
    }
    walk(&spec.items, st, &mut texts, &mut bools);
    (texts, bools)
}

/// True when the panel carries its own action button (`Extract >`, `Save`,
/// `Connect >` ...). Those buttons already dispatch the tool's run path, so a
/// second Run button below the form is a duplicate - the original forms never
/// had one, and clicking it only ever repeated or errored.
pub fn panel_has_action(spec: &PanelSpec) -> bool {
    const PASSIVE: &[&str] = &[
        "exit", "close", "cancel", "quit", "about", "help", "&about", "ok", "back", "return",
    ];
    fn walk(items: &[Item]) -> bool {
        for it in items {
            match it {
                Item::Button(l) => {
                    let l = l.trim().to_ascii_lowercase();
                    if !PASSIVE.iter().any(|p| l == *p) {
                        return true;
                    }
                }
                Item::Row(v) | Item::Col(v) => {
                    if walk(v) {
                        return true;
                    }
                }
                Item::Group { items, .. } => {
                    if walk(items) {
                        return true;
                    }
                }
                Item::Split { left, right } => {
                    if walk(left) || walk(right) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }
    walk(&spec.items)
}

pub fn show_panel(ui: &mut egui::Ui, spec: &PanelSpec, st: &mut PanelState) {
    // Banner: the PS3 wordmark plus the tool name, like the originals - but
    // sized as a page header rather than a poster. It used to be 26 px over
    // 20 px over a subtitle over a rule, which cost about 90 px of a 640 px
    // page to say the name the sidebar had just said.
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.label(
            egui::RichText::new("PS3")
                .color(egui::Color32::from_rgb(34, 211, 238))
                .size(17.0)
                .strong(),
        );
        ui.label(
            egui::RichText::new(spec.title)
                .color(egui::Color32::from_rgb(226, 232, 240))
                .size(17.0),
        );
        if !spec.subtitle.is_empty() {
            ui.label(
                egui::RichText::new(spec.subtitle)
                    .color(egui::Color32::from_rgb(85, 100, 122))
                    .size(11.0),
            );
        }
    });
    ui.add_space(8.0);

    // Leave room for the Run row and the output console: a panel built from a
    // 700 px-tall VB form must not push them off the bottom of the window.
    let panel_h = (ui.available_height() - 96.0).max(200.0);
    let col = max_caption_w(&spec.items, ui.available_width());
    CAP_COL.with(|c| c.set(col));
    egui::ScrollArea::vertical().max_height(panel_h).show(ui, |ui| {
        for it in &spec.items {
            draw_item(ui, it, st);
            ui.add_space(3.0);
        }
    });
    CAP_COL.with(|c| c.set(0.0));
}

// â”€â”€ PARAM.SFO Editor â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
//
// Control list transcribed from PARAM_SFO_Editor.exe (VB5, 63 child
// windows). Bit tables were read back from the oracle by setting one bit
// at a time and reading which boxes lit up.

pub const SFO_KEYS: &[&str] = &[
    "TITLE_ID", "DISC_ID", "TITLE", "CATEGORY", "PARENTAL_LEVEL", "RESOLUTION",
    "SOUND_FORMAT", "ATTRIBUTE", "VERSION", "APP_VER", "TARGET_APP_VER",
    "DISC_VERSION", "CONTENT_ID", "NP_COMMUNICATION_ID", "BOOTABLE",
    "SAVEDATA_DIRECTORY", "SYSTEM_VER", "SYSTEM_ROOT_VER", "PUBTOOLVER",
    "PS3_SYSTEM_VER", "PSP_SYSTEM_VER", "ACCOUNT_ID", "PARAMS",
];

pub const SFO_CATEGORIES: &[&str] = &[
    "DG Disc Game (bluray)",
    "HG HDD Game",
    "GD Game Data",
    "SD Save Data",
    "MS PSP Save Data",
    "AV Blu-ray Movie",
    "AM Music Album",
    "AT Audio Track",
    "MP Music Playlist",
    "PC Photo Category",
    "PP Photo Album",
    "VT Video Track",
    "VR Video Record",
    "WP Wallpaper",
    "TV TV",
];

pub const SFO_SYSVER: &[&str] = &[
    "03.4000", "03.5000", "03.5500", "04.0000", "04.1000", "04.2000",
    "04.3000", "04.4000", "04.5000", "04.6000", "04.7000", "04.7500",
    "04.7600", "04.8000", "04.8100", "04.8200", "04.8300", "04.8400",
];

pub const SFO_PARENTAL: &[&str] = &[
    "0 - Unlocked", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11",
];

pub fn sfo_panel() -> PanelSpec {
    PanelSpec {
        title: "PARAM.SFO Editor",
        subtitle: "Edit PARAM.SFO / PARAM.SFX metadata fields",
        items: vec![
            Item::Path { label: "SFO file:", id: "sfo_path", save: false, def: "" },
            Item::Row(vec![
                Item::Entry { label: "Title ID:", id: "title_id", def: "" },
            ]),
            // The original puts the `Field:` drop-down where a caption would be
            // and lets the value box start at the field column, so the combo is
            // unlabelled on purpose.
            Item::Row(vec![
                Item::Combo { label: "", id: "field", opts: SFO_KEYS },
                Item::BigEntry { id: "value", height: 62.0 },
            ]),
            Item::Row(vec![
                Item::Combo { label: "Category:", id: "category", opts: SFO_CATEGORIES },
            ]),
            Item::Row(vec![
                Item::Combo { label: "PS3 System Ver:", id: "sysver", opts: SFO_SYSVER },
                Item::Combo { label: "Parental Lock Level:", id: "parental", opts: SFO_PARENTAL },
            ]),
            Item::Space(6.0),
            // Four columns, the way the original form lays them out: audio,
            // resolution, warnings, then remote-play with Bootable beneath it.
            Item::Row(vec![
                Item::Col(vec![Item::Group {
                    title: "Audio Format",
                    items: vec![
                        Item::Check { label: "2 LPCM", id: "snd_lpcm2" },
                        Item::Check { label: "5.1 Dolby Digital", id: "snd_dolby" },
                        Item::Check { label: "DTS Digital Surround", id: "snd_dts" },
                        Item::Check { label: "5.1 LPCM", id: "snd_lpcm51" },
                        Item::Check { label: "7.1 LPCM", id: "snd_lpcm71" },
                        Item::Check { label: "Background Music in game", id: "att_bgm" },
                    ],
                }]),
                Item::Col(vec![Item::Group {
                    title: "Video Resolution",
                    items: vec![
                        Item::Check { label: "1080", id: "res_1080" },
                        Item::Check { label: "720", id: "res_720" },
                        Item::Check { label: "576 (16:9)", id: "res_576w" },
                        Item::Check { label: "576", id: "res_576" },
                        Item::Check { label: "480 (16:9)", id: "res_480w" },
                        Item::Check { label: "480", id: "res_480" },
                    ],
                }]),
                Item::Col(vec![Item::Group {
                    title: "Warning Screens",
                    items: vec![
                        Item::Check { label: "Playstation Move Support", id: "att_movesup" },
                        Item::Check { label: "Move Controller", id: "att_move" },
                        Item::Check { label: "Navigation Controller", id: "att_nav" },
                        Item::Check { label: "Playstation Eye", id: "att_eye" },
                        Item::Check { label: "Calibration", id: "att_calib" },
                        Item::Check { label: "Stereoscopic 3D warning", id: "att_s3d" },
                    ],
                }]),
                Item::Col(vec![
                    Item::Group {
                        title: "PSP Remote Play",
                        items: vec![
                            Item::Check { label: "PSP Remote Play", id: "att_remote" },
                            Item::Radio { label: "PS Vita/PSPT:M4V/ATRAC", id: "psp_m4v", group: "psp" },
                            Item::Radio { label: "PS Vita/PSPT:AVC/AAC", id: "psp_avc", group: "psp" },
                            Item::Radio { label: "PS Vita:480p+PSPT:AVC", id: "psp_480p", group: "psp" },
                        ],
                    },
                    Item::Space(4.0),
                    Item::Group {
                        title: "Bootable",
                        items: vec![
                            Item::Check { label: "Bootable", id: "att_boot" },
                            Item::Check { label: "Install Package / PS3_EXTRA", id: "att_extra" },
                            Item::Check { label: "Support Game Purchase", id: "att_purchase" },
                        ],
                    },
                ]),
            ]),
            Item::Space(2.0),
            Item::Row(vec![
                Item::Button("Add Field"),
                Item::Button("Delete Field"),
                Item::Button("Load SFO"),
                Item::Button("Save"),
                Item::Button("New"),
            ]),
        ],
    }
}


/// Caption pass for generated panels: a VB `Label` with no window handle was
/// invisible to the control dump, so the generator emitted an uncaptioned
/// entry. Every panel input is bound to a runner field, and the field's name
/// is what the caption said, so fill the blank from there.
pub fn caption_bindings(
    items: &mut [Item],
    map: &std::collections::HashMap<&'static str, &'static str>,
) {
    fn walk(items: &mut [Item], map: &std::collections::HashMap<&'static str, &'static str>) {
        for it in items.iter_mut() {
            match it {
                Item::Row(v) | Item::Col(v) => walk(v, map),
                Item::Group { items, .. } => walk(items, map),
                Item::Split { left, right } => {
                    walk(left, map);
                    walk(right, map);
                }
                Item::Entry { label, id, .. }
                | Item::WideEntry { label, id, .. }
                | Item::Combo { label, id, .. }
                | Item::Path { label, id, .. } => {
                    if label.is_empty() {
                        if let Some(f) = map.get(id) {
                            // Field names carry " (blank = x)" style hints for
                            // the CLI; a caption wants just the noun.
                            let head = f.split(" (").next().unwrap_or(f).trim();
                            *label = head;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    walk(items, map);
}

/// Panel registry. Hand-built panels win; everything else falls through to
/// the transcribed tables in `panels_gen` (generated from the original exes'
/// control dumps). A tool with no transcription keeps the generic runner.
pub fn panel_for(tool_name: &str) -> Option<PanelSpec> {
    match tool_name {
        "SFO Editor" => Some(sfo_panel()),
        "PS3 Liberator" => Some(psn_liberator_panel()),
        // These two forms defeat the generator: the FTP Client's toolbar is a
        // row of owner-drawn combos with no captions the OCR can anchor to, and
        // PS2 Classics stacks four tab pages into one control list. Hand
        // layouts keep the original's control order and the binding ids.
        "FTP Client" => Some(ftp_client_panel()),
        "PS2 Classics Crypt" => Some(ps2_classics_panel()),
        "Registry Editor" => Some(registry_editor_panel()),
        "Create PS3_EXTRA" => Some(create_ps3_extra_panel()),
        "FTP Data Sync" => Some(ftp_data_sync_panel()),
        "PS3 Package GUI" => Some(ps3_package_gui_panel()),
        "Get Console ID" => Some(get_console_id_panel()),
        "XMB XML Generator" => Some(xmb_xml_panel()),
        "BdEmu Partition Tool" => Some(bdemu_panel()),
        "PS3 HDD Browser" => Some(hdd_browser_panel()),
        "lastGAME Customizer" => Some(lastgame_panel()),
        "Cover Uploader" => Some(cover_uploader_panel()),
        "RetroXMB Creator" => Some(retroxmb_panel()),
        "mmRAS Client" => Some(mmras_panel()),
        "Disc SFB Editor" => Some(disc_sfb_panel()),
        "Web Debugger" => Some(web_debugger_panel()),
        "Web Temp Monitor" => Some(web_temp_panel()),
        "Game Settings" => Some(game_settings_panel()),
        "PS1 Mem Card Manager" => Some(memcard_panel()),
        "Get Symbols" => Some(get_symbols_panel()),
        "PKG ContentID" => Some(pkg_contentid_panel()),
        "File Splitter" => Some(file_splitter_panel()),
        "Game Integrity" => Some(game_integrity_panel()),
        "mmTM Theme Install" => Some(mmtm_panel()),
        "Games Database" => Some(games_database_panel()),
        "NET Server" => Some(net_server_panel()),
        "ISO Inspector" => Some(iso_inspect_panel()),
        "EDAT NPD Inspector" => Some(edat_inspect_panel()),
        "PBP Packer" => Some(pbp_pack_panel()),
        "PSISO Tool" => Some(psiso_panel()),
        "genPS3ISO GUI" => Some(genps3iso_panel()),
        // The Eboot tools have no captured original - they are new work on top
        // of the Eboot Resigner form, so they keep its shape: paths, then the
        // action button on the bottom row.
        "Eboot Info" => Some(eboot_info_panel()),
        "Eboot Resigner" => Some(eboot_resign_panel()),
        "Eboot Decrypter" => Some(eboot_decrypt_panel()),
        "Eboot Firmware Resigner" => Some(eboot_fw_resign_panel()),
        "Eboot String Patcher" => Some(eboot_string_patch_panel()),
        _ => augmented_panel(tool_name),
    }
}

/// Generated panels miss the fields whose input the original took from a file
/// dialog, so the panel has no control to attach them to. Those are appended
/// here with their own ids and bound like any other field, which keeps the
/// generated layout intact and still leaves nothing unreachable.
fn augmented_panel(tool_name: &str) -> Option<PanelSpec> {
    let mut spec = crate::panels_gen::generated_panel_for(tool_name)?;
    let extra: Vec<Item> = match tool_name {
        "Disc SFB Editor" => vec![
            Entry { label: "Hybrid flags:", id: "x_hyb", def: "" },
            Entry { label: "Version:", id: "x_ver", def: "" },
        ],
        "RetroXMB Creator" => vec![
            Entry { label: "Game name:", id: "x_name", def: "" },
            Combo {
                label: "Platform:",
                id: "x_plat",
                opts: &["NES", "SNES", "GBA", "GB", "N64", "GENESIS", "PS1"],
            },
            Path { label: "Icon (ICON0.PNG):", id: "x_icon", save: false, def: "" },
            Path { label: "Output directory:", id: "x_outdir", save: false, def: "" },
        ],
        "Cover Uploader" => vec![Entry { label: "Title ID:", id: "x_tid", def: "" }],
        "HDD Hex Viewer" => vec![
            Path { label: "File:", id: "x_file", save: false, def: "" },
            Combo {
                label: "Length:",
                id: "x_len",
                opts: &["256", "512", "1024", "2048", "4096"],
            },
        ],
        "lastGAME Customizer" => vec![
            Path { label: "lastGAME folder:", id: "x_tmpl", save: false, def: "" },
            Path { label: "Output PKG:", id: "x_pkg", save: true, def: "" },
            Combo { label: "Add Mode:", id: "x_add", opts: &["off", "on"] },
        ],
        "mmTM Theme Install" => vec![Entry { label: "PS3 IP:", id: "x_ip", def: "" }],
        _ => return Some(spec),
    };
    // Path-like inputs belong above the generated stack, the way the original
    // put its file pickers first; anything else closes the panel.
    if matches!(tool_name, "lastGAME Customizer" | "HDD Hex Viewer") {
        spec.items.splice(0..0, extra);
    } else {
        spec.items.extend(extra);
    }
    Some(spec)
}

// The five below read their input through a common file dialog the original
// never shows in a dump, so the generated panel had no way to name a file.
// Each gets a real path field wired to its runner field.

fn ps3_package_gui_panel() -> PanelSpec {
    PanelSpec {
        title: "PS3 Package GUI",
        subtitle: "Browse, inspect and extract a PS3 PKG",
        items: vec![
            Path { label: "PKG file:", id: "e_pkg", save: false, def: "" },
            Path { label: "Output dir:", id: "e_out", save: false, def: "" },
            Row(vec![
                Button("Extract >"),
                Combo {
                    label: "0 of 0 item (0 bytes)",
                    id: "m8",
                    opts: &[
                        "All Files",
                        "EBOOT / SELF / SPRX / EDAT / SFO",
                        "Pictures",
                        "PARAM.SFO",
                        "EBOOT.BIN",
                        "*.SELF",
                        "*.SPRX",
                        "*.EDAT",
                        "*.SDAT",
                        "*.DDS",
                        "TROPHY.TRP",
                    ],
                },
            ]),
            Split {
                left: vec![List { id: "e1", height: 200.0, rows: &[] }],
                right: vec![List { id: "e2", height: 200.0, rows: &[] }],
            },
        ],
    }
}

fn get_console_id_panel() -> PanelSpec {
    PanelSpec {
        title: "Get Console ID",
        subtitle: "Read the console id",
        items: vec![
            Path { label: "Flash dump:", id: "e_flash", save: false, def: "" },
            WideEntry { label: "Console ID:", id: "e2", def: "" },
            Entry { label: "FID:", id: "e1", def: "" },
            Check { label: "Add Separators", id: "c0" },
        ],
    }
}

/// The three forms below defeat the transcription generator. In the originals
/// every one of their fields is captioned by a label the OCR could not anchor
/// to a control, so the generated layout drew a stack of blank boxes with no
/// way to tell which was which - and in PSISO Tool's case it pasted the combo's
/// selected value ("PS3") on as the caption of the folder field. They are laid
/// out by hand here, in the originals' control order.
fn net_server_panel() -> PanelSpec {
    PanelSpec {
        title: "NET Server",
        subtitle: "Serve a game folder to the PS3 over HTTP",
        items: vec![
            WideEntry { label: "Root directory:", id: "e8", def: "" },
            Row(vec![
                // 38008 is ps3netsrv's port, and the original ships it as the
                // default. 8080 would look like a sensible choice and be wrong:
                // webMAN and multiMAN both expect 38008 on the console side.
                Entry { label: "Port:", id: "e19", def: "38008" },
                Button("Start >"),
            ]),
            // Ten share slots, one radio each. The original serves them as a
            // slot list rather than a single root, so a machine hosting several
            // game folders picks the slot rather than retyping a path.
            Row(vec![
                Radio { label: "Share 1", id: "r_share1", group: "shares" },
                Radio { label: "Share 2", id: "r_share2", group: "shares" },
                Radio { label: "Share 3", id: "r_share3", group: "shares" },
                Radio { label: "Share 4", id: "r_share4", group: "shares" },
                Radio { label: "Share 5", id: "r_share5", group: "shares" },
            ]),
            Row(vec![
                Radio { label: "Share 6", id: "r_share6", group: "shares" },
                Radio { label: "Share 7", id: "r_share7", group: "shares" },
                Radio { label: "Share 8", id: "r_share8", group: "shares" },
                Radio { label: "Share 9", id: "r_share9", group: "shares" },
                Radio { label: "Share 10", id: "r_share10", group: "shares" },
            ]),
            List { id: "e4", height: 300.0, rows: &[] },
        ],
    }
}

fn psiso_panel() -> PanelSpec {
    PanelSpec {
        title: "PSISO Tool",
        subtitle: "Patch a PS1/PS2/PS3/PSP image for playback on the PS3",
        items: vec![
            Row(vec![
                Combo {
                    label: "Image type:",
                    id: "m4",
                    opts: &["PS1", "PS2", "PS3", "PSP"],
                },
                Path { label: "Game folder:", id: "e2", save: false, def: "" },
                Button("Patch"),
            ]),
            Path { label: "Output ISO:", id: "x_out", save: true, def: "" },
            Entry { label: "Volume label:", id: "x_vol", def: "PS3VOLUME" },
            BigEntry { id: "e3", height: 300.0 },
        ],
    }
}

fn genps3iso_panel() -> PanelSpec {
    PanelSpec {
        title: "genPS3ISO GUI",
        subtitle: "Build a PS3 ISO (UDF 2.50 + ISO 9660) from a game folder",
        items: vec![
            Row(vec![
                Path { label: "Game folder:", id: "e5", save: false, def: "" },
                Button("Convert >"),
            ]),
            Row(vec![
                Path { label: "Output ISO:", id: "e3", save: true, def: "" },
                Check { label: "Dry run", id: "c1" },
            ]),
            Entry { label: "Volume label:", id: "x_vol", def: "PS3VOLUME" },
            Row(vec![
                Check { label: "Save As", id: "c7" },
                Check { label: "Split ISO", id: "c8" },
                Check { label: "Show ISO", id: "c6" },
            ]),
        ],
    }
}

fn iso_inspect_panel() -> PanelSpec {
    PanelSpec {
        title: "ISO Inspector",
        subtitle: "Read an ISO the way the console does: volume id, Joliet, tree, UDF",
        items: vec![
            Path { label: "ISO file:", id: "e_iso", save: false, def: "" },
            Button("Inspect >"),
        ],
    }
}

fn pbp_pack_panel() -> PanelSpec {
    PanelSpec {
        title: "PBP Packer",
        subtitle: "Build a PSP PBP from a folder holding any of the eight sections",
        items: vec![
            Path { label: "Section folder:", id: "e_pbpd", save: false, def: "" },
            Path { label: "Output PBP:", id: "e_pbpo", save: true, def: "" },
            Entry { label: "Version (blank = 1.0):", id: "e_pbpv", def: "" },
            Button("Pack >"),
        ],
    }
}

fn edat_inspect_panel() -> PanelSpec {
    PanelSpec {
        title: "EDAT NPD Inspector",
        subtitle: "Read an EDAT/SDAT header without a key: version, license, flags, blocks",
        items: vec![
            Path { label: "EDAT/SDAT file:", id: "e_edat", save: false, def: "" },
            Button("Inspect >"),
        ],
    }
}

fn xmb_xml_panel() -> PanelSpec {
    PanelSpec {
        title: "XMB XML Generator",
        subtitle: "Generate XMB XML entries",
        items: vec![
            Entry { label: "Title:", id: "e_title", def: "" },
            Entry { label: "Title ID:", id: "e_tid", def: "" },
            Path { label: "Output file (*.xml):", id: "e_xml", save: true, def: "" },
            List { id: "e1", height: 150.0, rows: &[] },
            Row(vec![
                Check { label: "Add Line Break", id: "c3" },
                Check { label: "Add Author Placeholder", id: "c2" },
                Check { label: "Sorted", id: "c0" },
            ]),
            Button("Save >"),
        ],
    }
}

fn bdemu_panel() -> PanelSpec {
    PanelSpec {
        title: "BdEmu Partition Tool",
        subtitle: "Inspect the emulated BD partition",
        items: vec![
            // Original toolbar: the drive combo plus Refresh, then the slot
            // list, then the resize row along the bottom.
            Row(vec![
                Path { label: "Drives:", id: "e_part", save: false, def: "" },
                Button("Refresh"),
            ]),
            List { id: "e6", height: 300.0, rows: &[] },
            Row(vec![
                Button("Change BDEMU Size"),
                Button("Change Size"),
                Combo { label: "", id: "m2", opts: &["46.6 GiB", "10 GiB", "20 GiB", "30 GiB", "40 GiB"] },
                Button("Add Slot"),
                Button("Remove Last Slot"),
            ]),
        ],
    }
}

// The original form: two-column rows, combos where the value is a fixed list,
// and a Make button at the bottom right. The generated version scattered the
// fields and left several uncaptioned.
fn lastgame_panel() -> PanelSpec {
    PanelSpec {
        title: "lastGAME Customizer",
        subtitle: "Create PKG files that mount games",
        items: vec![
            Row(vec![
                Combo {
                    label: "Item Type:",
                    id: "m22",
                    opts: &[
                        "1=PS3 GAME",
                        "2=AVCHD MOVIE",
                        "3=PS1 CLASSIC",
                        "4=PS2 CLASSIC",
                        "5=PSP",
                        "6=ISO",
                    ],
                },
                Button("Clear"),
            ]),
            Row(vec![Combo {
                label: "Launch from Device:",
                id: "m21",
                opts: &[
                    "/dev_usb000",
                    "/dev_usb001",
                    "/dev_usb002",
                    "/dev_usb003",
                    "/dev_usb004",
                    "/dev_usb005",
                    "/dev_usb006",
                    "/dev_usb007",
                ],
            }]),
            Path { label: "Path of SELF to run:", id: "e20", save: false, def: "" },
            Path { label: "Path of game folder:", id: "e18", save: false, def: "" },
            Row(vec![
                Entry { label: "Title ID:", id: "e24", def: "" },
                Entry { label: "Package Title ID:", id: "e0", def: "" },
            ]),
            Entry { label: "Title / Description:", id: "e23", def: "" },
            Row(vec![
                Check { label: "Add TitleID", id: "c_titleid" },
                Check { label: "Add Mode", id: "c_add" },
                Check { label: "Add Device", id: "c_device" },
            ]),
            Path { label: "Path for ICON0.PNG:", id: "e16", save: false, def: "" },
            Path { label: "Path for PIC1.PNG:", id: "e7", save: false, def: "" },
            Row(vec![Combo {
                label: "BD Mirror Mode:",
                id: "m1",
                opts: &["(off / INI value)", "on"],
            }]),
            Space(6.0),
            Path { label: "lastGAME folder:", id: "x_tmpl", save: false, def: "" },
            Path { label: "Output PKG:", id: "x_pkg", save: true, def: "" },
            Space(4.0),
            Row(vec![Button("Make >")]),
        ],
    }
}

fn retroxmb_panel() -> PanelSpec {
    PanelSpec {
        title: "Retro XMB",
        subtitle: "Build a retro XMB entry",
        items: vec![
            Combo {
                label: "Skin:",
                id: "m1",
                opts: &[
                    "Skin - 01.png", "Skin - 02.png", "Skin - 03.png", "Skin - 04.png",
                    "Skin - 05.png", "Skin - 06.png", "Skin - 07.png", "Skin - 08.png",
                    "Skin - 09.png", "Skin - 10.png", "Skin - 11.png", "Skin - NES.png",
                    "Skin - SNES.png", "Skin - GBA.png", "Skin - Genesis.png",
                ],
            },
            Combo {
                label: "RetroArch Cores Path:",
                id: "m13",
                opts: &[
                    "/dev_hdd0/game/SSNE10000/USRDIR/cores/",
                    "/dev_hdd0/game/SSNE10000/USRDIR/cores/RetroXMB/1.0.0.2/",
                    "/dev_hdd0/game/SSNE10000/USRDIR/cores/RetroXMB/1.0.0.3/",
                ],
            },
            Combo { label: "RetroArch Title ID:", id: "m14", opts: &["SSNE10000", "RETRO0000"] },
            Group {
                title: "GBA Settings:",
                items: vec![
                    Check { label: "XMB In-Game Disabled", id: "c10" },
                    Row(vec![
                        Check { label: "Rewind Enabled:", id: "c9" },
                        Combo {
                            label: "Granularity:",
                            id: "m8",
                            opts: &["10", "9", "8", "7", "6", "5", "4", "3", "2", "1"],
                        },
                    ]),
                    Check { label: "Aspect Ratio 4:3", id: "c7" },
                    Check { label: "Rename PKG", id: "c5" },
                    Row(vec![Button("Core Options...")]),
                ],
            },
            Combo {
                label: "Shader:",
                id: "m6",
                opts: &[
                    "xsai/super-2xsai.cg",
                    "bicubic/bicubic-fast.cg",
                    "bicubic/bicubic-normal.cg",
                    "bicubic/bicubic-sharp.cg",
                    "anti-aliasing/fxaa-edge-detect.cg",
                    "hqx/hq2x.cg",
                    "hqx/hq4x.cg",
                    "borders/aspect",
                    "borders/centered",
                ],
            },
            Row(vec![
                Radio { label: "Settings", id: "r4", group: "g0" },
                Radio { label: "Skins", id: "r3", group: "g0" },
            ]),
            Space(4.0),
            Group {
                title: "XMB entry",
                items: vec![
                    Entry { label: "Game name:", id: "x_name", def: "" },
                    Combo {
                        label: "Platform:",
                        id: "x_plat",
                        opts: &["NES", "SNES", "GBA", "GB", "N64", "GENESIS", "PS1"],
                    },
                    Path { label: "Icon (ICON0.PNG):", id: "x_icon", save: false, def: "" },
                    Path { label: "Output directory:", id: "x_outdir", save: false, def: "" },
                ],
            },
            Row(vec![Button("Save"), Button("Cancel")]),
        ],
    }
}

fn games_database_panel() -> PanelSpec {
    PanelSpec {
        title: "PS3 Games Database",
        subtitle: "Browse and filter the games database",
        items: vec![
            Row(vec![
                Entry { label: "Search:", id: "e8", def: "" },
                Combo {
                    label: "Filter:",
                    id: "m3",
                    opts: &[
                        "All Contents", "PSN", "DLC", "GAME", "DEMO", "KEY", "FIX",
                        "UPDATE", "PS1", "PS2", "PS3", "PSP", "PSVITA", "MINI",
                    ],
                },
                Button("Add Games..."),
                Button("Save"),
            ]),
            BigEntry { id: "e4", height: 56.0 },
            List { id: "e1", height: 400.0, rows: &[] },
        ],
    }
}

fn mmtm_panel() -> PanelSpec {
    PanelSpec {
        title: "multiMAN THM GUI",
        subtitle: "Tool to pack and unpack THM theme files for multiMAN",
        items: vec![
            Row(vec![
                Radio { label: "Unpack THM", id: "r11", group: "g0" },
                Radio { label: "Pack THM", id: "r10", group: "g0" },
                Radio { label: "Verify THM Folder", id: "r9", group: "g0" },
            ]),
            Path { label: "Theme File:", id: "e1", save: false, def: "" },
            Path { label: "Output Folder:", id: "e2", save: true, def: "" },
            BigEntry { id: "e6", height: 240.0 },
            Row(vec![
                Entry { label: "PS3 IP:", id: "x_ip", def: "10.0.0.8" },
                Button("Extract >"),
                Button("Close"),
            ]),
        ],
    }
}

fn game_integrity_panel() -> PanelSpec {
    PanelSpec {
        title: "Game Integrity",
        subtitle: "Calculate MD5 hashes and identify file modifications",
        items: vec![
            Row(vec![
                Path { label: "Source File or Folder:", id: "e5", save: false, def: "" },
                Check { label: "Hash File per Folder", id: "c1" },
            ]),
            BigEntry { id: "e3", height: 280.0 },
            Row(vec![
                Combo {
                    label: "",
                    id: "m2",
                    opts: &["MD5", "SHA-1", "CRC32", "PKG SHA-1"],
                },
                Check { label: "Include Size", id: "c0" },
                Button("Verify >"),
                Button("Close"),
            ]),
        ],
    }
}

fn file_splitter_panel() -> PanelSpec {
    PanelSpec {
        title: "File Splitter",
        subtitle: "Join and split files larger than 4 GB",
        items: vec![
            Path { label: "Source File or Folder:", id: "e7", save: false, def: "" },
            Path { label: "Output Folder:", id: "e5", save: true, def: "" },
            Row(vec![
                Combo {
                    label: "Split Size:",
                    id: "m2",
                    opts: &["4 GB", "3 GB", "2 GB", "1 GB"],
                },
                Combo {
                    label: "Split Extension:",
                    id: "m1",
                    opts: &[".666", ".part", ".part00", ".###", ".##", ".#", ".000", ".00", ".0"],
                },
                Check { label: "Ask if want to delete source", id: "c0" },
            ]),
            BigEntry { id: "splitlog", height: 220.0 },
            Row(vec![Button("Split >"), Button("Close")]),
        ],
    }
}

fn pkg_contentid_panel() -> PanelSpec {
    PanelSpec {
        title: "PS3 ContentID",
        subtitle: "View the ContentID of PlayStation 3 package files",
        items: vec![
            Path { label: "PKG file:", id: "e5", save: false, def: "" },
            BigEntry { id: "e9", height: 60.0 },
            WideEntry { label: "New ContentID:", id: "e2", def: "" },
            Check { label: "Add Separators", id: "c0" },
            BigEntry { id: "pkglog", height: 160.0 },
            Row(vec![Button("Open"), Button("Extract"), Button("Close")]),
        ],
    }
}

fn eboot_info_panel() -> PanelSpec {
    PanelSpec {
        title: "Eboot Info",
        subtitle: "Read the SCE / SELF / ELF headers without touching a byte",
        items: vec![
            Path { label: "EBOOT / SELF / ELF:", id: "e0", save: false, def: "" },
            Row(vec![Button("Read Info >"), Button("Close")]),
        ],
    }
}

fn eboot_resign_panel() -> PanelSpec {
    PanelSpec {
        title: "Eboot Resigner",
        subtitle: "Sign an ELF into a HEN/CFW EBOOT.BIN with an NPDRM free licence",
        items: vec![
            Path { label: "Input ELF:", id: "e0", save: false, def: "" },
            Path { label: "Output EBOOT (*.BIN):", id: "e1", save: true, def: "" },
            WideEntry { label: "Content ID (blank = default):", id: "e2", def: "" },
            Row(vec![Button("Resign >"), Button("Close")]),
        ],
    }
}

fn eboot_decrypt_panel() -> PanelSpec {
    PanelSpec {
        title: "Eboot Decrypter",
        subtitle: "Decrypt an EBOOT.BIN / SELF / SPRX back to a plain ELF",
        items: vec![
            Path { label: "Input EBOOT / SELF / SPRX:", id: "e0", save: false, def: "" },
            Path { label: "Output ELF:", id: "e1", save: true, def: "" },
            Row(vec![Button("Decrypt >"), Button("Close")]),
        ],
    }
}

fn eboot_fw_resign_panel() -> PanelSpec {
    PanelSpec {
        title: "Eboot Firmware Resigner",
        subtitle: "Sign an ELF for a chosen firmware - the keyset decides the key revision, app version and fw version",
        items: vec![
            Combo {
                label: "Target firmware:",
                id: "m1",
                opts: &[
                    "4.81", "4.80", "4.78", "4.76", "4.75", "4.70", "4.66",
                    "4.65", "4.60", "4.55", "4.53", "4.50", "4.21", "4.20",
                    "4.11", "3.74", "3.66", "3.61", "3.56", "3.55", "3.50",
                    "3.42", "3.30",
                ],
            },
            Path { label: "Input file:", id: "e1", save: false, def: "" },
            Path { label: "Output file (*.self):", id: "e2", save: true, def: "" },
            WideEntry { label: "Content ID (blank = default):", id: "e3", def: "" },
            Row(vec![Button("Resign >"), Button("Close")]),
        ],
    }
}

fn eboot_string_patch_panel() -> PanelSpec {
    PanelSpec {
        title: "Eboot String Patcher",
        subtitle: "Replace a string in a decrypted EBOOT.ELF, growing the last segment when it has to",
        items: vec![
            Path { label: "Input ELF:", id: "e0", save: false, def: "" },
            Path { label: "Output ELF:", id: "e1", save: true, def: "" },
            Row(vec![
                Entry { label: "Find text:", id: "e2", def: "" },
                Entry { label: "Replace text:", id: "e3", def: "" },
            ]),
            Row(vec![Button("Patch >"), Button("Close")]),
        ],
    }
}

fn get_symbols_panel() -> PanelSpec {
    PanelSpec {
        title: "Get CFW Symbols",
        subtitle: "Find up to ~80% of the symbols in a CFW firmware dump",
        items: vec![
            Group {
                title: "Target (Unknown Symbols)",
                items: vec![
                    Row(vec![
                        Combo {
                            label: "Version:",
                            id: "m12",
                            opts: &["4_81", "4_80", "4_78", "4_76", "4_75", "4_70", "4_66", "4_65", "4_60", "4_55", "4_53", "4_50"],
                        },
                        Combo {
                            label: "Search within:",
                            id: "m10",
                            opts: &["2000", "10000", "C000", "8000", "4000", "1000", "800", "400", "0"],
                        },
                        Combo {
                            label: "Min bytes:",
                            id: "m11",
                            opts: &["16", "40", "36", "32", "28", "24", "20", "12", "8", "4"],
                        },
                    ]),
                    Entry { label: "lv2_kernel.elf:", id: "e13", def: "" },
                    Entry { label: "Output File:", id: "e14", def: "" },
                ],
            },
            Group {
                title: "Source (Known Symbols)",
                items: vec![
                    Combo {
                        label: "symbols.h:",
                        id: "m16",
                        opts: &["symbols_446.h", "symbols_465.h", "symbols_470.h", "symbols_475.h", "symbols_476.h", "symbols_478.h", "symbols_480.h", "symbols_481.h"],
                    },
                    Entry { label: "lv2_kernel.elf:", id: "e17", def: "" },
                ],
            },
            Row(vec![
                Button("Get Symbols >"),
                Check { label: "Interactive Mode", id: "c7" },
            ]),
            BigEntry { id: "symlog", height: 140.0 },
        ],
    }
}

fn memcard_panel() -> PanelSpec {
    PanelSpec {
        title: "Memory Card 1",
        subtitle: "Manage PS1 memory card images",
        items: vec![
            // Two slots, side by side, the way the original presents them: one
            // card in slot 1 and one in slot 2, each with its own path box, its
            // own save list and its own New / Delete / Save As row.
            Split {
                left: vec![
                    Label("Memory Card 1"),
                    Path { label: "Card image:", id: "e7", save: false, def: "" },
                    List { id: "e8", height: 300.0, rows: &[] },
                    Row(vec![
                        Button("New"),
                        Button("Delete"),
                        Button("Save As..."),
                    ]),
                ],
                right: vec![
                    Label("Memory Card 2"),
                    Path { label: "Card image:", id: "e10", save: false, def: "" },
                    List { id: "e9", height: 300.0, rows: &[] },
                    Row(vec![
                        Button("New"),
                        Button("Delete"),
                        Button("Save As..."),
                    ]),
                ],
            },
            Space(6.0),
            // The slot keys. The original labels them by the card slot each one
            // writes to rather than by function, so they are ported as-is.
            Row(vec![
                Button("4"),
                Button("3"),
                Button("8"),
                Button("=?"),
            ]),
        ],
    }
}

fn game_settings_panel() -> PanelSpec {
    PanelSpec {
        title: "PS3 Game Settings Manager",
        subtitle: "Configure the per-game settings for your multiMAN games",
        items: vec![
            Path { label: "Games Folder:", id: "e6", save: false, def: "I:\\GAMES\\" },
            Space(2.0),
            Split {
                left: vec![
                    List { id: "e7", height: 400.0, rows: &[] },
                ],
                right: vec![
                    Entry { label: "Title:", id: "e4", def: "" },
                    // The original puts the category filter list to the right of
                    // the flag column, under a bare `Category:` caption.
                    Split {
                        left: vec![
                            Combo { label: "Type:", id: "m16", opts: &["DISC", "HDD", "USB"] },
                            Group {
                                title: "Flags",
                                items: vec![
                                    Check { label: "Direct Boot:", id: "c15" },
                                    Check { label: "BD Mirror:", id: "c14" },
                                    Check { label: "USB Patch:", id: "c13" },
                                    Check { label: "Favorite:", id: "c12" },
                                    Check { label: "Ext. Game Data:", id: "c11" },
                                ],
                            },
                            Group {
                                title: "Protection",
                                items: vec![
                                    Check { label: "Is PS3:", id: "c10" },
                                    Check { label: "Is Locked:", id: "c9" },
                                    Check { label: "Is Protected:", id: "c8" },
                                ],
                            },
                            Row(vec![Button("Default Settings")]),
                            Combo {
                                label: "Show:",
                                id: "m0",
                                opts: &[
                                    "List All Games", "Favorites Only", "Non-Favorites",
                                    "BD Mirror Only", "Non-BD Mirror", "Direct Boot",
                                    "Non-Direct Boot", "External Game Data",
                                ],
                            },
                            Row(vec![Button("Save")]),
                        ],
                        right: vec![
                            Label("Category:"),
                            List {
                                id: "e17",
                                height: 285.0,
                                rows: &[
                                    "OTHER", "ACTION", "ADVENTURE", "FAMILY", "FIGHTING",
                                    "PARTY", "PLATFORM", "PUZZLE", "ROLEPLAY", "RACING",
                                    "SHOOTER", "SIM", "SPORTS", "STRATEGY", "TRIVIA", "3D",
                                ],
                            },
                        ],
                    },
                ],
            },
        ],
    }
}

fn web_temp_panel() -> PanelSpec {
    PanelSpec {
        title: "Web Temp Monitor",
        subtitle: "Poll the console's temperature over http",
        items: vec![
            Row(vec![
                Entry { label: "PS3 IP:", id: "e2", def: "10.0.0.8" },
                Button("Connect >"),
            ]),
            Space(4.0),
            BigEntry { id: "tempview", height: 360.0 },
        ],
    }
}

fn web_debugger_panel() -> PanelSpec {
    PanelSpec {
        title: "PS3 Web Debugger",
        subtitle: "Poke lv1/lv2 memory and browse the PS3 web server",
        items: vec![
            Row(vec![
                Entry { label: "PS3 IP:", id: "e13", def: "10.0.0.8" },
                Combo { label: "Console:", id: "m12", opts: &["lv2", "lv1"] },
                Entry { label: "Address:", id: "e11", def: "/" },
                Button("Go"),
            ]),
            Row(vec![
                Entry { label: "Poke:", id: "e1", def: "0000000000000000" },
                Entry { label: "End:", id: "e4", def: "0000000000000000" },
                Button("Poke"),
                Button("Read"),
            ]),
            BigEntry { id: "webview", height: 300.0 },
        ],
    }
}

fn disc_sfb_panel() -> PanelSpec {
    PanelSpec {
        title: "PS3_DISC.SFB edit",
        subtitle: "View & edit the Title ID of PS3_DISC.SFB for PlayStation 3 games",
        items: vec![
            Path { label: "PS3_DISC.SFB:", id: "e1", save: false, def: "" },
            BigEntry { id: "e4", height: 150.0 },
            Row(vec![Button("Save"), Button("Close")]),
            Space(6.0),
            Entry { label: "Hybrid Flags:", id: "x_hyb", def: "" },
            Entry { label: "Version:", id: "x_ver", def: "" },
        ],
    }
}

fn mmras_panel() -> PanelSpec {
    PanelSpec {
        title: "mmRAS Client",
        subtitle: "Remote access client for multiMAN",
        items: vec![
            Row(vec![
                Entry { label: "PS3:", id: "e3", def: "10.0.0.8" },
                Entry { label: "Port:", id: "e6", def: "38008" },
                Button("Connect >"),
                // The original's help button sits next to Connect, not in a
                // menu: mmRAS needs a key on the console and the `?` explains
                // where it goes.
                Button("?"),
                Combo {
                    label: "Quality:",
                    id: "m1",
                    opts: &["100", "90", "80", "70", "60", "50", "40", "30", "20", "10"],
                },
                Combo {
                    label: "Resolution:",
                    id: "m0",
                    opts: &["1280x720", "960x540", "Maximized"],
                },
            ]),
            Space(4.0),
            Entry { label: "Command:", id: "x_cmd", def: "" },
            List { id: "screen", height: 380.0, rows: &[] },
        ],
    }
}

fn cover_uploader_panel() -> PanelSpec {
    PanelSpec {
        title: "Cover Uploader",
        subtitle: "Copy, paste and upload cover images to multiMAN's covers folder",
        items: vec![
            Split {
                left: vec![List { id: "preview", height: 360.0, rows: &[] }],
                right: vec![
                    Path { label: "File Name:", id: "e4", save: false, def: "" },
                    Combo { label: "Type:", id: "m7", opts: &["PS3", "Retro (PS2)", "Retro (PSX)"] },
                    Entry { label: "PS3 IP Address:", id: "e6", def: "10.0.0.8" },
                    Combo {
                        label: "Remote Path:",
                        id: "m5",
                        opts: &[
                            "/dev_hdd0/game/BLES80608/USRDIR/covers/",
                            "/dev_hdd0/game/BLES80608/USRDIR/covers_retro/psx",
                            "/dev_hdd0/game/IRISMAN00/USRDIR/covers/",
                            "/dev_hdd0/GAMES/covers/",
                            "/dev_hdd0/GAMEZ/covers/",
                        ],
                    },
                    Group {
                        title: "Options",
                        items: vec![
                            Check { label: "Upper Case", id: "c3" },
                            Check { label: "Enable FTP", id: "c1" },
                            Check { label: "Auto Upload", id: "c2" },
                        ],
                    },
                    Entry { label: "Title ID:", id: "x_tid", def: "" },
                    Row(vec![Button("Upload >")]),
                ],
            },
        ],
    }
}

fn hdd_browser_panel() -> PanelSpec {
    PanelSpec {
        title: "PS3 HDD Browser",
        subtitle: "Browse a PS3 hard disk image",
        items: vec![
            Path { label: "HDD image:", id: "e_hdd", save: false, def: "" },
            Row(vec![
                Combo { label: "", id: "m2", opts: &["dev_hdd0", "dev_hdd1"] },
                Combo { label: "", id: "m6", opts: &["/"] },
            ]),
            Split {
                left: vec![List { id: "e1", height: 220.0, rows: &[] }],
                right: vec![List { id: "e4", height: 220.0, rows: &[] }],
            },
        ],
    }
}

fn ftp_data_sync_panel() -> PanelSpec {
    PanelSpec {
        title: "FTP Data Sync",
        subtitle: "Sync folders over FTP",
        items: vec![
            Row(vec![
                Entry { label: "PS3 IP Address:", id: "e9", def: "" },
                Combo { label: "Port:", id: "x_port", opts: &["21", "2121"] },
                Path { label: "Backup to:", id: "e12", save: false, def: "" },
            ]),
            Entry { label: "Remote path:", id: "x_remote", def: "" },
            Split {
                left: vec![List { id: "e4", height: 240.0, rows: &[] }],
                right: vec![List { id: "e3", height: 240.0, rows: &[] }],
            },
            BigEntry { id: "e7", height: 56.0 },
            Row(vec![
                Radio { label: "PS3", id: "r2", group: "g0" },
                Radio { label: "Local", id: "r1", group: "g0" },
                Button("Sync >"),
            ]),
        ],
    }
}

fn create_ps3_extra_panel() -> PanelSpec {
    PanelSpec {
        title: "Create PS3_EXTRA",
        subtitle: "Build a PS3_EXTRA folder",
        items: vec![
            Row(vec![
                Path { label: "Path for GAMES folder:", id: "e6", save: false, def: "" },
                Button("Refresh"),
            ]),
            List { id: "e0", height: 280.0, rows: &[] },
            // The original's bottom bar: the hint caption, the three package
            // toggles, then Start. `Title` is this port's own input (the
            // original read the title out of the game's PARAM.SFO), so it rides
            // the line above rather than replacing the hint.
            Row(vec![Entry { label: "Title:", id: "x_title", def: "" }]),
            Row(vec![
                Label("Search PKG/MP4/P3T files in game folder and:"),
                Check { label: "PS3_UPDATE", id: "x_update" },
                Check { label: "PS3_CONTENT", id: "x_content" },
                Check { label: "PS3_GAME/PKGDIR", id: "x_pkgdir" },
                Button("Start >"),
            ]),
        ],
    }
}

fn registry_editor_panel() -> PanelSpec {
    PanelSpec {
        title: "Registry Editor",
        subtitle: "Read the PS3 registry",
        items: vec![
            Path { label: "Registry file:", id: "e14", save: false, def: "" },
            Row(vec![
                Col(vec![List { id: "e0", height: 300.0, rows: &[] }]),
                Col(vec![
                    Entry { label: "Value:", id: "e11", def: "" },
                    Entry { label: "Data Size:", id: "e10", def: "" },
                    Combo { label: "Data Type:", id: "m9", opts: &["Binary", "Integer", "String"] },
                    Entry { label: "Checksum:", id: "e8", def: "" },
                    Entry { label: "Flags:", id: "e7", def: "" },
                    Entry { label: "Data Offset:", id: "e6", def: "" },
                    Entry { label: "Key Offset:", id: "e5", def: "" },
                    Entry { label: "Header ID:", id: "e3", def: "" },
                    Button("Modify"),
                ]),
            ]),
            List { id: "e1", height: 120.0, rows: &[] },
            BigEntry { id: "e2", height: 70.0 },
        ],
    }
}

fn ftp_client_panel() -> PanelSpec {
    PanelSpec {
        title: "FTP Client",
        subtitle: "Remote access to the PS3 from the PC",
        items: vec![
            Row(vec![
                Entry { label: "Server:", id: "e11", def: "" },
                Combo { label: "Port:", id: "m12", opts: &["21", "2121"] },
                Button("Connect >"),
            ]),
            Row(vec![
                // The original opens with `root` in the remote box, not a
                // dev_hdd0 path: the FTP server presents `/` as `root`.
                Entry { label: "Remote path:", id: "e13", def: "root" },
                Path { label: "Local path:", id: "e20", save: false, def: "" },
            ]),
            Row(vec![
                Combo {
                    label: "Operation:",
                    id: "x_op",
                    opts: &["list", "download", "upload", "mkdir", "delete"],
                },
                Button("Options"),
            ]),
            List { id: "e4", height: 340.0, rows: &[] },
        ],
    }
}

fn ps2_classics_panel() -> PanelSpec {
    PanelSpec {
        title: "PS2 Classics Crypt",
        subtitle: "Decrypt PS2 Classics and encrypt any PS2 ISO for the PS3",
        items: vec![
            Row(vec![
                Radio { label: "Decrypt", id: "r35", group: "g0" },
                Radio { label: "Encrypt", id: "r36", group: "g0" },
                Button("Make PKG"),
                Button("Options"),
            ]),
            Path { label: "Encrypted Image:", id: "e42", save: false, def: "" },
            Path { label: "Output file:", id: "e44", save: true, def: "" },
            Group {
                title: "Content / license",
                items: vec![
                    WideEntry { label: "Content ID:", id: "e40", def: "2P0001-PS2U10000_00-0000111122223333" },
                    Path { label: "Klicensee:", id: "e22", save: false, def: "" },
                ],
            },
            Row(vec![
                Group {
                    title: "Image Type",
                    items: vec![
                        Radio { label: "DVD", id: "r32", group: "g29" },
                        Radio { label: "CD", id: "r31", group: "g29" },
                        Button("Add LIMG Sector"),
                    ],
                },
                Group {
                    title: "Target",
                    items: vec![
                        Radio { label: "CEX", id: "r27", group: "g26" },
                        Radio { label: "DEX", id: "r28", group: "g26" },
                        Button("Encrypt VMC"),
                    ],
                },
            ]),
            List { id: "e33", height: 190.0, rows: &[] },
            Row(vec![Button("Decrypt >")]),
        ],
    }
}


// Bit tables read back from the oracle: set one bit in a throwaway SFO,
// launch PARAM_SFO_Editor.exe, read which boxes lit up. Verified against
// the template game (RESOLUTION 63, SOUND_FORMAT 771, ATTRIBUTE 0).
pub const RES_480: u32 = 0x01;
pub const RES_576: u32 = 0x02;
pub const RES_720: u32 = 0x04;
pub const RES_1080: u32 = 0x08;
pub const RES_480W: u32 = 0x10;
pub const RES_576W: u32 = 0x20;

pub const SND_LPCM2: u32 = 0x001;
pub const SND_LPCM51: u32 = 0x004;
pub const SND_LPCM71: u32 = 0x010;
pub const SND_DOLBY: u32 = 0x102;
pub const SND_DTS: u32 = 0x202;

pub const ATT_BGM: u32 = 0x000020;
pub const ATT_REMOTE: u32 = 0x000080;
pub const ATT_MOVE: u32 = 0x000100;
pub const ATT_NAV: u32 = 0x000200;
pub const ATT_EYE: u32 = 0x000400;
pub const ATT_CALIB: u32 = 0x000800;
pub const ATT_S3D: u32 = 0x001000;
pub const ATT_EXTRA: u32 = 0x020000;
pub const ATT_PURCHASE: u32 = 0x080000;
pub const ATT_MOVESUP: u32 = 0x800000;
/// PSP remote-play radio bits. The third option (480p) is not a single
/// bit â€” every isolated bit was tested and none lights it.
pub const ATT_PSP_M4V: u32 = 0x000001;
pub const ATT_PSP_AVC: u32 = 0x000004;
pub const ATT_PSP_EXPORT: u32 = 0x000002;

fn get_str(entries: &[ps3lib::SfoEntry], key: &str) -> String {
    entries
        .iter()
        .find(|e| e.key == key)
        .map(|e| match &e.value {
            ps3lib::SfoValue::Utf8(s) => s.clone(),
            ps3lib::SfoValue::Int32(v) => v.to_string(),
        })
        .unwrap_or_default()
}

fn get_int(entries: &[ps3lib::SfoEntry], key: &str) -> u32 {
    entries
        .iter()
        .find(|e| e.key == key)
        .map(|e| match &e.value {
            ps3lib::SfoValue::Int32(v) => *v,
            ps3lib::SfoValue::Utf8(s) => s.trim().parse().unwrap_or(0),
        })
        .unwrap_or(0)
}

fn put(entries: &mut Vec<ps3lib::SfoEntry>, key: &str, value: &str) {
    if let Some(e) = entries.iter_mut().find(|e| e.key == key) {
        match e.fmt {
            0x0404 => {
                e.value = ps3lib::SfoValue::Int32(value.trim().parse().unwrap_or(0));
            }
            _ => e.value = ps3lib::SfoValue::Utf8(value.to_string()),
        }
    } else {
        entries.push(ps3lib::SfoEntry {
            key: key.to_string(),
            fmt: 0x0204,
            value: ps3lib::SfoValue::Utf8(value.to_string()),
            max_len: 0,
            orig_len: 0,
            raw: Vec::new(),
        });
    }
}

fn put_int(entries: &mut Vec<ps3lib::SfoEntry>, key: &str, v: u32) {
    if let Some(e) = entries.iter_mut().find(|e| e.key == key) {
        e.fmt = 0x0404;
        e.value = ps3lib::SfoValue::Int32(v);
    } else {
        entries.push(ps3lib::SfoEntry {
            key: key.to_string(),
            fmt: 0x0404,
            value: ps3lib::SfoValue::Int32(v),
            max_len: 0,
            orig_len: 0,
            raw: Vec::new(),
        });
    }
}

/// Pull every field the panel shows out of the file on disk.
pub fn sfo_load(st: &mut PanelState) -> Result<String, String> {
    let path = st.text_of("sfo_path").trim().to_string();
    if path.is_empty() {
        return Err("Pick an SFO file first".into());
    }
    let entries = ps3lib::sfo_parse(FsPath::new(&path)).map_err(|e| e.to_string())?;

    st.set_text("title_id", &get_str(&entries, "TITLE_ID"));
    let cat = get_str(&entries, "CATEGORY");
    st.set_text(
        "category",
        SFO_CATEGORIES
            .iter()
            .find(|c| c.starts_with(&cat))
            .copied()
            .unwrap_or(SFO_CATEGORIES[0]),
    );
    let sv = get_str(&entries, "PS3_SYSTEM_VER");
    st.set_text(
        "sysver",
        SFO_SYSVER.iter().find(|c| **c == sv).copied().unwrap_or(SFO_SYSVER[0]),
    );
    let pl = get_int(&entries, "PARENTAL_LEVEL");
    st.set_text(
        "parental",
        SFO_PARENTAL.get(pl as usize).copied().unwrap_or(SFO_PARENTAL[0]),
    );

    let res = get_int(&entries, "RESOLUTION");
    for (id, bit) in [
        ("res_480", RES_480), ("res_576", RES_576), ("res_720", RES_720),
        ("res_1080", RES_1080), ("res_480w", RES_480W), ("res_576w", RES_576W),
    ] {
        st.set_flag(id, res & bit != 0);
    }
    let snd = get_int(&entries, "SOUND_FORMAT");
    for (id, bit) in [
        ("snd_lpcm2", SND_LPCM2), ("snd_lpcm51", SND_LPCM51),
        ("snd_lpcm71", SND_LPCM71), ("snd_dolby", SND_DOLBY), ("snd_dts", SND_DTS),
    ] {
        st.set_flag(id, snd & bit != 0);
    }
    let att = get_int(&entries, "ATTRIBUTE");
    for (id, bit) in [
        ("att_bgm", ATT_BGM), ("att_remote", ATT_REMOTE), ("att_move", ATT_MOVE),
        ("att_nav", ATT_NAV), ("att_eye", ATT_EYE), ("att_calib", ATT_CALIB),
        ("att_s3d", ATT_S3D), ("att_extra", ATT_EXTRA),
        ("att_purchase", ATT_PURCHASE), ("att_movesup", ATT_MOVESUP),
        ("att_boot", 0), // BOOTABLE is its own key, handled below
    ] {
        st.set_flag(id, bit != 0 && att & bit != 0);
    }
    st.set_flag("att_boot", get_int(&entries, "BOOTABLE") != 0);

    st.radio.insert("psp", if att & ATT_PSP_M4V != 0 {
        "psp_m4v".to_string()
    } else if att & ATT_PSP_AVC != 0 {
        "psp_avc".to_string()
    } else {
        String::new()
    });

    // Show the selected field's current value in the big box.
    let field = st.text_of("field").to_string();
    if !field.is_empty() {
        st.set_text("value", &get_str(&entries, &field));
    }
    Ok(format!("Loaded {} ({} fields)", path, entries.len()))
}

/// Write every panel field back, rebuilding the SFO.
pub fn sfo_save(st: &mut PanelState) -> Result<String, String> {
    let path = st.text_of("sfo_path").trim().to_string();
    if path.is_empty() {
        return Err("Pick an SFO file first".into());
    }
    let mut entries = ps3lib::sfo_parse(FsPath::new(&path)).map_err(|e| e.to_string())?;

    put(&mut entries, "TITLE_ID", st.text_of("title_id"));
    let cat = st.text_of("category").to_string();
    if let Some(code) = cat.split_whitespace().next() {
        put(&mut entries, "CATEGORY", code);
    }
    put(&mut entries, "PS3_SYSTEM_VER", st.text_of("sysver"));
    let pl: u32 = st
        .text_of("parental")
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    put_int(&mut entries, "PARENTAL_LEVEL", pl);

    let mut res = 0u32;
    for (id, bit) in [
        ("res_480", RES_480), ("res_576", RES_576), ("res_720", RES_720),
        ("res_1080", RES_1080), ("res_480w", RES_480W), ("res_576w", RES_576W),
    ] {
        if st.flag(id) { res |= bit; }
    }
    put_int(&mut entries, "RESOLUTION", res);

    let mut snd = 0u32;
    for (id, bit) in [
        ("snd_lpcm2", SND_LPCM2), ("snd_lpcm51", SND_LPCM51),
        ("snd_lpcm71", SND_LPCM71), ("snd_dolby", SND_DOLBY), ("snd_dts", SND_DTS),
    ] {
        if st.flag(id) { snd |= bit; }
    }
    put_int(&mut entries, "SOUND_FORMAT", snd);

    // Rebuild ATTRIBUTE from the boxes, preserving any bits the panel does
    // not expose so an unknown flag is never silently dropped.
    let known = ATT_BGM | ATT_REMOTE | ATT_MOVE | ATT_NAV | ATT_EYE | ATT_CALIB
        | ATT_S3D | ATT_EXTRA | ATT_PURCHASE | ATT_MOVESUP
        | ATT_PSP_M4V | ATT_PSP_AVC | ATT_PSP_EXPORT;
    let mut att = get_int(&entries, "ATTRIBUTE") & !known;
    for (id, bit) in [
        ("att_bgm", ATT_BGM), ("att_move", ATT_MOVE), ("att_nav", ATT_NAV),
        ("att_eye", ATT_EYE), ("att_calib", ATT_CALIB), ("att_s3d", ATT_S3D),
        ("att_extra", ATT_EXTRA), ("att_purchase", ATT_PURCHASE),
        ("att_movesup", ATT_MOVESUP),
    ] {
        if st.flag(id) { att |= bit; }
    }
    if st.flag("att_remote") {
        att |= ATT_REMOTE;
    }
    match st.radio_of("psp") {
        "psp_m4v" => att |= ATT_PSP_M4V,
        "psp_avc" => att |= ATT_PSP_AVC,
        _ => {}
    }
    put_int(&mut entries, "ATTRIBUTE", att);
    put_int(&mut entries, "BOOTABLE", if st.flag("att_boot") { 1 } else { 0 });

    // The big box edits whichever key the Field combo is on.
    let field = st.text_of("field").to_string();
    let val = st.text_of("value").to_string();
    if !field.is_empty() && !val.is_empty() {
        put(&mut entries, &field, &val);
    }

    ps3lib::sfo_write(FsPath::new(&path), &entries).map_err(|e| e.to_string())?;
    Ok(format!(
        "Saved {} ({} fields)\nRESOLUTION=0x{:02X}  SOUND_FORMAT=0x{:03X}  ATTRIBUTE=0x{:06X}",
        path,
        entries.len(),
        res,
        snd,
        att
    ))
}

/// Add Field: create the key shown in the combo if it is missing.
pub fn sfo_add_field(st: &mut PanelState) -> Result<String, String> {
    let path = st.text_of("sfo_path").trim().to_string();
    if path.is_empty() {
        return Err("Pick an SFO file first".into());
    }
    let field = st.text_of("field").to_string();
    let val = st.text_of("value").to_string();
    let mut entries = ps3lib::sfo_parse(FsPath::new(&path)).map_err(|e| e.to_string())?;
    if entries.iter().any(|e| e.key == field) {
        return Err(format!("{} already exists", field));
    }
    put(&mut entries, &field, &val);
    ps3lib::sfo_write(FsPath::new(&path), &entries).map_err(|e| e.to_string())?;
    Ok(format!("Added {} ({} fields)", field, entries.len()))
}

pub fn sfo_del_field(st: &mut PanelState) -> Result<String, String> {
    let path = st.text_of("sfo_path").trim().to_string();
    if path.is_empty() {
        return Err("Pick an SFO file first".into());
    }
    let field = st.text_of("field").to_string();
    let mut entries = ps3lib::sfo_parse(FsPath::new(&path)).map_err(|e| e.to_string())?;
    let before = entries.len();
    entries.retain(|e| e.key != field);
    if entries.len() == before {
        return Err(format!("{} not present", field));
    }
    ps3lib::sfo_write(FsPath::new(&path), &entries).map_err(|e| e.to_string())?;
    Ok(format!("Removed {} ({} fields left)", field, entries.len()))
}

// ---------------------------------------------------------------------------
// PS3 Liberator
//
// Transcribed from a live enumeration of the running original: control ids
// 13-52, in creation order, with the original's own captions (including the
// "OUPUT DIRECTORY" typo, which is what the shipped window says). The four
// "LIBERATE GAME AS" buttons are the mode selector, exactly as they are in the
// original, and the Extra menu's actions are reproduced as a command strip
// below the form.
// ---------------------------------------------------------------------------
pub fn psn_liberator_panel() -> PanelSpec {
    PanelSpec {
        title: "PS3 LIBERATOR",
        subtitle: "Liberate PSN content and convert it to a disc",
        items: vec![
            Label("------------------------------------- MAIN GAME -------------------------------------"),
            Path { label: "PSN Game Package File (*.pkg):", id: "e15", save: false, def: "" },
            Path { label: "PSN Game Folder:", id: "e18", save: false, def: "" },
            Label("---------------------------- INTEGRATE PACKAGES ----------------------------"),
            Path { label: "PSN Game(s) Unlock-Package Directory:", id: "e24", save: false, def: "" },
            Path { label: "PSN Game(s) Patch(es) Directory:", id: "e28", save: false, def: "" },
            Path { label: "PSN Game(s) DLC(s) Directory:", id: "e32", save: false, def: "" },
            Label("------------------------- RIFs and RAPs DIRECTORY --------------------------"),
            Path { label: "RIFs and RAPs Directory:", id: "e36", save: false, def: "" },
            Path { label: "OUPUT Directory:", id: "e39", save: false, def: "" },
            WideEntry { label: "Content ID (optional):", id: "e_cid", def: "" },
            Label("----------------------- L I B E R A T E   G A M E   A S ------------------------"),
            Row(vec![
                Button("GAME FOLDER"),
                Button("PKG"),
                Button("ISO"),
                Button("DISC FOLDER"),
            ]),
            Row(vec![
                Check { label: "Passthrough Mode", id: "c46" },
                Space(24.0),
                Label("RESIGN TO"),
                Radio { label: "3.55", id: "r48", group: "resign" },
                Radio { label: "4.21", id: "r49", group: "resign" },
            ]),
            Space(4.0),
            Group {
                title: "Extra",
                items: vec![
                    // The original's menu entries as a command strip. Two rows,
                    // because eight buttons on one line run off the panel edge
                    // and the row renderer does not wrap a fixed-width strip.
                    Row(vec![
                        Button("Update Database"),
                        Button("Import Klic.log"),
                        Button("Make PKG Install Disc"),
                        Button("Convert *.rif to *.rap"),
                        Button("Create PS2 Placeholder RAP"),
                    ]),
                    Row(vec![
                        Label("Liberate:"),
                        Button("PS1"),
                        Button("PS2"),
                        Button("MINI"),
                        Button("DLC"),
                        Button("THEME"),
                        Button("AVATAR"),
                    ]),
                ],
            },
            Space(6.0),
            Label("Credits: @Brunestud, @RipCord, @DeLiGht, @Hykem, @aldostools, @eslab, @Skiller, @SchillauI"),
            Label("made by Rudi Rastelli"),
        ],
    }
}
#[cfg(test)]
mod dialog_tests {
    use super::*;

    /// A caption that names its file type must reach the dialog as a filter,
    /// because that is the only thing a `Path` control knows about itself.
    #[test]
    fn a_caption_naming_a_type_becomes_a_filter() {
        assert_eq!(path_exts("Output PKG:"), vec!["pkg"]);
        assert_eq!(path_exts("Output ISO:"), vec!["iso"]);
        assert_eq!(path_exts("Output PBP:"), vec!["pbp"]);
        assert_eq!(path_exts("Output ELF:"), vec!["elf"]);
        assert_eq!(path_exts("PSN Game Package File (*.pkg):"), vec!["pkg"]);
        assert_eq!(path_exts("Output file (*.xml):"), vec!["xml"]);
        // Nothing named means nothing guessed: a wrong default extension makes
        // the dialog write `save.iso` when the tool wanted something else.
        assert!(path_exts("Output file:").is_empty());
        assert!(path_exts("Klicensee:").is_empty());
    }

    /// The decrypter's input caption names three kinds of file, and the file it
    /// exists to open - an encrypted EBOOT.BIN - was the one the old
    /// single-extension filter hid.
    #[test]
    fn a_caption_naming_several_types_offers_all_of_them() {
        let exts = path_exts("Input EBOOT / SELF / SPRX:");
        assert!(exts.contains(&"bin"), "{exts:?}");
        assert!(exts.contains(&"self"), "{exts:?}");
        assert!(exts.contains(&"sprx"), "{exts:?}");
        assert_eq!(exts.first().copied(), Some("bin"));
    }

    /// The original panels mix file and folder outputs, and the caption is the
    /// only thing that tells them apart. A folder caption sent to a Save dialog
    /// asks the reader to name a file that will never exist.
    #[test]
    fn a_folder_caption_gets_a_folder_picker() {
        assert!(wants_folder("Output Folder:"));
        assert!(wants_folder("Output directory:"));
        assert!(wants_folder("lastGAME folder:"));
        assert!(wants_folder("PSN Game(s) DLC(s) Directory:"));
        // A caption offering either keeps the file picker; a folder picker
        // there would lose the file case.
        assert!(!wants_folder("Source File or Folder:"));
        assert!(!wants_folder("Output PKG:"));
        assert!(!wants_folder("Output ISO:"));
    }

    /// The reported bug: a name typed without an extension came back without
    /// one, and the tool then wrote a file nothing else could find.
    #[test]
    fn a_saved_name_without_an_extension_gets_one() {
        let p = std::path::PathBuf::from(r"C:\out\mykey");
        assert_eq!(ensure_ext(p, "rap"), std::path::PathBuf::from(r"C:\out\mykey.rap"));
        // A name that already carries one is left exactly as typed.
        let p = std::path::PathBuf::from(r"C:\out\mykey.rif");
        assert_eq!(ensure_ext(p, "rap"), std::path::PathBuf::from(r"C:\out\mykey.rif"));
    }

    /// Every save field on every panel has to survive this: either it is a
    /// folder, or its caption names an extension, or it is a type the panel
    /// genuinely leaves open. This pins the last group so a new save field
    /// cannot quietly join it.
    #[test]
    fn no_save_field_is_left_without_a_type() {
        let mut open: Vec<&'static str> = Vec::new();
        fn walk(items: &[Item], open: &mut Vec<&'static str>) {
            for it in items {
                match it {
                    Item::Row(v) | Item::Col(v) => walk(v, open),
                    Item::Group { items, .. } => walk(items, open),
                    Item::Split { left, right } => {
                        walk(left, open);
                        walk(right, open);
                    }
                    Item::Path { label, save: true, .. } => {
                        if path_exts(label).is_empty() && !wants_folder(label) {
                            open.push(*label);
                        }
                    }
                    _ => {}
                }
            }
        }
        for name in [
            "SFO Editor", "PS3 Liberator", "FTP Client", "PS2 Classics Crypt",
            "Registry Editor", "Create PS3_EXTRA", "FTP Data Sync",
            "PS3 Package GUI", "Get Console ID", "XMB XML Generator",
            "BdEmu Partition Tool", "PS3 HDD Browser", "lastGAME Customizer",
            "Cover Uploader", "RetroXMB Creator", "mmRAS Client",
            "Disc SFB Editor", "Web Debugger", "Web Temp Monitor",
            "Game Settings", "PS1 Mem Card Manager", "Get Symbols",
            "PKG ContentID", "File Splitter", "Game Integrity",
            "mmTM Theme Install", "Games Database", "NET Server",
            "ISO Inspector", "EDAT NPD Inspector", "PBP Packer",
            "PSISO Tool", "genPS3ISO GUI", "Eboot Info",
            "Eboot Firmware Resigner", "Eboot String Patcher",
        ] {
            if let Some(spec) = panel_for(name) {
                walk(&spec.items, &mut open);
            }
        }
        assert_eq!(
            open,
            vec!["Output file:"],
            "a save field with no extension and no folder caption: {:?}",
            open
        );
    }
}
