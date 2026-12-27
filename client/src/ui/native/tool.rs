//! Unified chrome, cards, buttons, and owner-drawn lists for Library, Ping, Add, and Guide.
use super::*;

pub(super) const TOOL_HEADER: i32 = 68;
pub(super) const TOOL_SIDEBAR: i32 = 268;
pub(super) const TOOL_WIDE: i32 = 680;
pub(super) const DIVIDER: u32 = rgb(0x263752);
pub(super) const GOLD: u32 = rgb(0xffd166);
pub(super) const SEL_BG: u32 = rgb(0x1e3b64);
pub(super) const DANGER_BG: u32 = rgb(0x3a2232);
pub(super) const DANGER_HOVER: u32 = rgb(0x562b40);
pub(super) const DANGER_FG: u32 = rgb(0xffbdc8);
pub(super) const UPDATE_BG: u32 = rgb(0x1b4252);
pub(super) const UPDATE_HOVER: u32 = rgb(0x235568);

#[derive(Clone, Copy)]
pub(crate) struct CardSpec {
    pub rect: [i32; 4],
    pub focus_id: i32,
    pub on_pilot: bool,
    pub radius: i32,
    pub search_icon: bool,
    pub badge: Option<&'static str>,
}

#[derive(Clone, Copy)]
pub(crate) struct ToolLayout {
    pub width: i32,
    pub wide: bool,
    pub pad: i32,
    pub sidebar_x: i32,
    pub sidebar_w: i32,
    pub main_w: i32,
}

thread_local! {
    static TOOL: Cell<Option<ToolLayout>> = const { Cell::new(None) };
    static CARDS: RefCell<Vec<CardSpec>> = const { RefCell::new(Vec::new()) };
    static DIVIDERS: RefCell<Vec<[i32; 4]>> = const { RefCell::new(Vec::new()) };
    static FOCUSED_ID: Cell<i32> = const { Cell::new(0) };
}

pub(super) fn is_tool_active() -> bool {
    TOOL.get().is_some()
}

pub(super) fn clear_tool() {
    TOOL.set(None);
    CARDS.with_borrow_mut(Vec::clear);
    DIVIDERS.with_borrow_mut(Vec::clear);
    FOCUSED_ID.set(0);
}

pub(super) fn set_focused_control(hwnd: HWND, id: i32) {
    let prev = FOCUSED_ID.replace(id);
    if prev == id {
        return;
    }
    CARDS.with_borrow(|cards| {
        let offset = px(OFFSET.get());
        for card in cards {
            if card.focus_id != 0 && (card.focus_id == prev || card.focus_id == id) {
                let [x, y, w, h] = card.rect;
                let r = RECT {
                    left: px(x) - px(2),
                    top: px(y) - offset - px(2),
                    right: px(x + w) + px(2),
                    bottom: px(y + h) + px(2),
                };
                unsafe {
                    InvalidateRect(hwnd, &r, 0);
                }
            }
        }
    });
}

impl Window {
    pub(crate) fn tool_layout(&mut self, extent: i32) -> ToolLayout {
        let mut width = self.width;
        unsafe {
            if !is_building() && GetWindowLongW(self.hwnd, GWL_STYLE) as u32 & WS_VSCROLL != 0 {
                width += units(GetSystemMetricsForDpi(SM_CXVSCROLL, DPI.get() as _));
            }
        }
        loop {
            let wide = width >= TOOL_WIDE;
            let has_sidebar = wide && SIDEBAR_PAGES.get();
            let pad = if wide { 20 } else { 18 };
            let sidebar_w = if has_sidebar { TOOL_SIDEBAR } else { width };
            let sidebar_x = if has_sidebar { width - sidebar_w } else { 0 };
            let main_w = if has_sidebar { sidebar_x } else { width };
            self.extent = if wide {
                extent.max(self.height)
            } else {
                extent
            };
            if !is_building() {
                self.scroll(0);
                self.size();
                if self.width < width {
                    width = self.width;
                    continue;
                }
            }
            let layout = ToolLayout {
                width,
                wide,
                pad,
                sidebar_x,
                sidebar_w,
                main_w,
            };
            TOOL.set(Some(layout));
            CARDS.with_borrow_mut(Vec::clear);
            DIVIDERS.with_borrow_mut(Vec::clear);
            return layout;
        }
    }

    pub(crate) fn card(&self, spec: CardSpec) {
        CARDS.with_borrow_mut(|v| v.push(spec));
    }

    pub(crate) fn divider(&self, rect: [i32; 4]) {
        DIVIDERS.with_borrow_mut(|v| v.push(rect));
    }
}

pub(super) fn tool_static_bg(hwnd: HWND, child: HWND, id: i32) -> u32 {
    if matches!(id, TITLE | 100) {
        return PILOT;
    }
    if let Some(layout) = TOOL.get() {
        if !child.is_null() {
            let mut r = RECT::default();
            unsafe {
                GetWindowRect(child, &mut r);
                MapWindowPoints(null_mut(), hwnd, (&mut r as *mut RECT).cast(), 2);
            }
            let cx = units((r.left + r.right) / 2);
            let cy = units((r.top + r.bottom) / 2) + OFFSET.get();
            // Check if the static label lives inside a rounded card first.
            let in_card =
                CARDS.with_borrow(|cards| {
                    cards.iter().find_map(|c| {
                        let [x, y, w, h] = c.rect;
                        (cx >= x && cx <= x + w && cy >= y && cy <= y + h)
                            .then_some(if c.on_pilot { FIELD } else { PANEL })
                    })
                });
            if let Some(bg) = in_card {
                return bg;
            }
            if cy < TOOL_HEADER {
                return PILOT;
            }
            if layout.wide && SIDEBAR_PAGES.get() && cx >= layout.sidebar_x {
                return PILOT;
            }
        }
    }
    BG
}

pub(super) fn edit_background(id: i32) -> u32 {
    if id == ALIAS && TOOL.get().is_some_and(|l| l.wide) {
        FIELD
    } else {
        PANEL
    }
}

pub(super) fn combo_parent_bg(hwnd: HWND) -> u32 {
    let parent = unsafe { GetParent(hwnd) };
    let mut r = RECT::default();
    unsafe {
        GetWindowRect(hwnd, &mut r);
        MapWindowPoints(null_mut(), parent, (&mut r as *mut RECT).cast(), 2);
    }
    if let Some(layout) = TOOL.get() {
        let cx = units((r.left + r.right) / 2);
        let cy = units((r.top + r.bottom) / 2) + OFFSET.get();
        if layout.wide && cx >= layout.sidebar_x && cy >= TOOL_HEADER {
            return PILOT;
        }
    }
    BG
}

pub(super) unsafe fn paint_tool(dc: HDC, width_px: i32, height_px: i32, offset_px: i32) {
    let Some(layout) = TOOL.get() else {
        return;
    };
    let rect = |x1, y1, x2, y2| RECT {
        left: px(x1),
        top: px(y1) - offset_px,
        right: px(x2),
        bottom: px(y2) - offset_px,
    };

    // Header band in PILOT matching Home's left panel.
    let header_bottom = px(TOOL_HEADER) - offset_px;
    if header_bottom > 0 {
        let header = RECT {
            left: 0,
            top: (-offset_px).max(-px(TOOL_HEADER)),
            right: width_px,
            bottom: header_bottom,
        };
        fill(dc, header, PILOT);
        fill(
            dc,
            RECT {
                left: 0,
                top: header_bottom - 1,
                right: width_px,
                bottom: header_bottom,
            },
            DIVIDER,
        );
    }

    // Wide action sidebar in PILOT for cohesive split geometry with Home.
    if layout.wide && SIDEBAR_PAGES.get() {
        let sx = px(layout.sidebar_x);
        fill(
            dc,
            RECT {
                left: sx,
                top: header_bottom.max(0),
                right: width_px,
                bottom: height_px,
            },
            PILOT,
        );
        fill(
            dc,
            RECT {
                left: sx,
                top: header_bottom.max(0),
                right: sx + 1,
                bottom: height_px,
            },
            DIVIDER,
        );
    }

    // Hairline dividers.
    DIVIDERS.with_borrow(|divs| {
        for &[x, y, w, h] in divs {
            let r = RECT {
                left: px(x),
                top: px(y) - offset_px,
                right: px(x + w),
                bottom: (px(y + h) - offset_px).max(px(y) - offset_px + 1),
            };
            fill(dc, r, DIVIDER);
        }
    });

    // Rounded cards behind inputs, lists, notices, and Guide steps.
    let focused = FOCUSED_ID.get();
    SetBkMode(dc, TRANSPARENT as _);
    CARDS.with_borrow(|cards| {
        for card in cards {
            let [x, y, w, h] = card.rect;
            let bg = if card.on_pilot { FIELD } else { PANEL };
            let active = card.focus_id != 0 && focused == card.focus_id;
            let border = if active {
                ACCENT
            } else if card.on_pilot {
                BORDER
            } else {
                DIVIDER
            };
            rounded(dc, rect(x, y, x + w, y + h), bg, border, card.radius);
            if card.search_icon {
                text(
                    dc,
                    "\u{e721}",
                    rect(x + 10, y, x + 32, y + h),
                    Font::Icon,
                    if active { ACCENT } else { DIM },
                    DT_CENTER,
                );
            }
            if let Some(badge) = card.badge {
                let bx = x + 14;
                let by = y + 13;
                let size = 26;
                rounded(dc, rect(bx, by, bx + size, by + size), FIELD, BORDER, 13);
                text(
                    dc,
                    badge,
                    rect(bx, by, bx + size, by + size),
                    Font::Bold,
                    if badge == "★" { GOLD } else { ACCENT },
                    DT_CENTER,
                );
            }
        }
    });
}

thread_local! {
    static SIDEBAR_PAGES: Cell<bool> = const { Cell::new(false) };
}

impl Window {
    pub(crate) fn set_sidebar(&self, enabled: bool) {
        SIDEBAR_PAGES.set(enabled);
    }
}

pub(super) unsafe fn tool_button(item: &DRAWITEMSTRUCT) {
    let dc = item.hDC;
    let id = item.CtlID as i32;
    let disabled = item.itemState & ODS_DISABLED != 0;
    let hover = !disabled && HOVER.get() == id;
    let focused = item.itemState & ODS_FOCUS != 0;
    let pressed = item.itemState & ODS_SELECTED != 0;
    let mut r = item.rcItem;
    let name = window_text(item.hwndItem);
    let parent = GetParent(item.hwndItem);
    let bg = if id == BACK {
        PILOT
    } else if let Some(layout) = TOOL.get() {
        let mut wr = RECT::default();
        GetWindowRect(item.hwndItem, &mut wr);
        MapWindowPoints(null_mut(), parent, (&mut wr as *mut RECT).cast(), 2);
        let cx = units((wr.left + wr.right) / 2);
        let cy = units((wr.top + wr.bottom) / 2) + OFFSET.get();
        if cy < TOOL_HEADER {
            PILOT
        } else if layout.wide && SIDEBAR_PAGES.get() && cx >= layout.sidebar_x {
            PILOT
        } else {
            BG
        }
    } else {
        BG
    };
    fill(dc, r, bg);
    SetBkMode(dc, TRANSPARENT as _);

    let has_update = id == CHECK_UPDATE && name.starts_with("Обновить до ");
    let is_star = id == STAR;
    let is_star_on = is_star && name.trim() == "★";
    let neutral_base = if bg == PILOT { FIELD } else { PANEL };

    let (base, over, fg, glyph) = match id {
        BACK => {
            let icon = if name.starts_with("Отменить") {
                "\u{e711}"
            } else {
                "\u{e72b}"
            };
            (FIELD, BUTTON, WHITE, icon)
        }
        SELECT | SAVE => (PRIMARY, rgb(0x3166ec), WHITE, "\u{e73e}"),
        CHECK_UPDATE if has_update => (UPDATE_BG, UPDATE_HOVER, MINT, "\u{e896}"),
        CHECK_UPDATE => (neutral_base, BUTTON, WHITE, "\u{e72c}"),
        ADD => (neutral_base, BUTTON, ACCENT, "\u{e710}"),
        STAR => (
            neutral_base,
            BUTTON,
            if is_star_on { GOLD } else { DIM },
            if is_star_on { "\u{e735}" } else { "\u{e734}" },
        ),
        PROBE => (neutral_base, BUTTON, WHITE, "\u{e9ce}"),
        PING => (neutral_base, BUTTON, ACCENT, "\u{e9d9}"),
        REFRESH | REFRESH_ALL => (neutral_base, BUTTON, WHITE, "\u{e72c}"),
        RENAME => (neutral_base, BUTTON, WHITE, "\u{e8ac}"),
        REMOVE | REMOVE_NODE => (DANGER_BG, DANGER_HOVER, DANGER_FG, "\u{e74d}"),
        PASTE => (neutral_base, BUTTON, WHITE, "\u{e77f}"),
        FILE => (neutral_base, BUTTON, WHITE, "\u{e8e5}"),
        SINGLE => (neutral_base, BUTTON, WHITE, "\u{e768}"),
        COMPARE => (neutral_base, BUTTON, ACCENT, "\u{e9d9}"),
        TUNE => (UPDATE_BG, UPDATE_HOVER, MINT, "\u{e945}"),
        RESTORE => (neutral_base, BUTTON, WHITE, "\u{e7a7}"),
        COPY_DIAG => (neutral_base, BUTTON, WHITE, "\u{e8c8}"),
        _ => (neutral_base, BUTTON, WHITE, ""),
    };

    let primary = matches!(id, SELECT | SAVE);
    let danger = matches!(id, REMOVE | REMOVE_NODE);
    let face = if primary { Font::Bold } else { Font::Small };
    let color = if disabled { DIM } else { fg };
    let btn_fill = if disabled {
        if bg == PILOT {
            rgb(0x162944)
        } else {
            rgb(0x111a2b)
        }
    } else if pressed {
        if danger {
            STOP
        } else {
            rgb(0x15386d)
        }
    } else if hover {
        over
    } else {
        base
    };
    let border = if focused {
        ACCENT
    } else if disabled {
        if bg == PILOT {
            rgb(0x213654)
        } else {
            rgb(0x1e2c42)
        }
    } else if primary || has_update {
        btn_fill
    } else if danger {
        rgb(0x523044)
    } else if id == TUNE {
        rgb(0x265c70)
    } else {
        BORDER
    };

    rounded(dc, r, btn_fill, border, 8);
    if is_star {
        text(dc, glyph, r, Font::Icon, color, DT_CENTER);
        return;
    }

    r.left += px(8);
    r.right -= px(8);
    if !glyph.is_empty() {
        let old = SelectObject(dc, FONTS.get()[face as usize]);
        let label = wide(&name);
        let mut size = SIZE::default();
        GetTextExtentPoint32W(dc, label.as_ptr(), label.len() as i32 - 1, &mut size);
        SelectObject(dc, old);
        let gap = px(20);
        if size.cx + gap <= r.right - r.left {
            let x = (r.left + r.right - size.cx - gap) / 2;
            text(
                dc,
                glyph,
                RECT {
                    left: x,
                    right: x + gap,
                    ..r
                },
                Font::Icon,
                color,
                DT_LEFT,
            );
            r.left += gap;
        }
    }
    text(dc, &name, r, face, color, DT_CENTER);
}

pub(super) unsafe fn tool_list_item(item: &DRAWITEMSTRUCT) {
    let dc = item.hDC;
    let rect = item.rcItem;
    let selected = item.itemState & ODS_SELECTED != 0;
    fill(dc, rect, PANEL);
    if item.itemID == u32::MAX {
        return;
    }
    let size = SendMessageW(item.hwndItem, LB_GETTEXTLEN, item.itemID as usize, 0);
    if size < 0 {
        return;
    }
    let mut buf = vec![0u16; size as usize + 1];
    SendMessageW(
        item.hwndItem,
        LB_GETTEXT,
        item.itemID as usize,
        buf.as_mut_ptr() as _,
    );
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let raw = String::from_utf16_lossy(&buf[..len]);
    let trimmed = raw.trim_start();

    let mut inner = RECT {
        left: rect.left + px(2),
        top: rect.top + px(2),
        right: rect.right - px(2),
        bottom: rect.bottom - px(2),
    };
    if selected {
        rounded(dc, inner, SEL_BG, rgb(0x2e5891), 7);
        rounded(
            dc,
            RECT {
                left: inner.left + px(3),
                top: inner.top + px(7),
                right: inner.left + px(6),
                bottom: inner.bottom - px(7),
            },
            ACCENT,
            ACCENT,
            2,
        );
    } else {
        // Subtle hairline divider between unselected rows.
        fill(
            dc,
            RECT {
                left: inner.left + px(10),
                top: rect.bottom - 1,
                right: inner.right - px(10),
                bottom: rect.bottom,
            },
            rgb(0x1b2940),
        );
    }

    SetBkMode(dc, TRANSPARENT as _);
    inner.left += px(12);
    inner.right -= px(10);

    // Ping list rows have the shape "<stat>     <star?><label>".
    if let Some((stat, rest)) = trimmed.split_once("     ") {
        let row_w = inner.right - inner.left;
        let stat_w = if row_w >= px(420) {
            px(184)
        } else if stat == "—" {
            px(30)
        } else {
            px(164).min(row_w * 42 / 100)
        };
        let stat_color = if stat.contains("0%") {
            MINT
        } else if stat.contains("Нет") {
            ERROR
        } else if stat == "—" {
            DIM
        } else {
            ACCENT
        };
        text(
            dc,
            stat,
            RECT {
                right: inner.left + stat_w,
                ..inner
            },
            Font::Meter,
            stat_color,
            DT_LEFT,
        );
        inner.left += stat_w + px(8);
        let name = if let Some(after_star) = rest.strip_prefix("★ ") {
            text(
                dc,
                "\u{e735}",
                RECT {
                    right: inner.left + px(18),
                    ..inner
                },
                Font::Icon,
                GOLD,
                DT_LEFT,
            );
            inner.left += px(19);
            after_star
        } else {
            rest
        };
        text(
            dc,
            name,
            inner,
            if selected { Font::Bold } else { Font::Body },
            WHITE,
            DT_LEFT,
        );
        return;
    }

    // Library rows have the shape "<star?><label>   ·   <meta...>".
    let name_part = if let Some(after_star) = trimmed.strip_prefix("★ ") {
        text(
            dc,
            "\u{e735}",
            RECT {
                right: inner.left + px(18),
                ..inner
            },
            Font::Icon,
            GOLD,
            DT_LEFT,
        );
        inner.left += px(19);
        after_star
    } else {
        trimmed
    };

    if let Some((title, meta)) = name_part.split_once("   ·   ") {
        let face = if selected { Font::Bold } else { Font::Body };
        let old = SelectObject(dc, FONTS.get()[face as usize]);
        let wide_title = wide(title);
        let mut sz = SIZE::default();
        GetTextExtentPoint32W(
            dc,
            wide_title.as_ptr(),
            wide_title.len() as i32 - 1,
            &mut sz,
        );
        SelectObject(dc, old);
        let avail = inner.right - inner.left;
        let max_title = (avail * 62 / 100).min(sz.cx + px(4));
        text(
            dc,
            title,
            RECT {
                right: inner.left + max_title,
                ..inner
            },
            face,
            WHITE,
            DT_LEFT,
        );
        let meta_left = inner.left + max_title + px(10);
        if meta_left + px(40) < inner.right {
            text(
                dc,
                meta,
                RECT {
                    left: meta_left,
                    ..inner
                },
                Font::Small,
                if selected { MUTED } else { DIM },
                DT_LEFT,
            );
        }
    } else {
        text(
            dc,
            name_part,
            inner,
            if selected { Font::Bold } else { Font::Body },
            WHITE,
            DT_LEFT,
        );
    }
}
