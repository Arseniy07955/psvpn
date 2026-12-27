//! The control panel and the console sheet share one logical (96 DPI) layout.
use super::*;

pub(super) const PILOT: u32 = rgb(0x14294a);
pub(super) const FIELD: u32 = rgb(0x1c3559);
pub(super) const MINT: u32 = rgb(0x6de6c3);
pub(super) const DIM: u32 = rgb(0x91a9c9);
const TRACK: u32 = rgb(0x537096);

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    Full,
    Compact,
    Tool,
}

#[derive(Clone, Copy)]
pub(crate) struct HomeLayout {
    pub pad: i32,
    pub pilot: i32,
    pub action: i32,
    pub controls: i32,
    pub bottom: i32,
    pub meters: i32,
    width: i32,
    stacked: bool,
    compact: bool,
}

impl HomeLayout {
    pub fn console(self) -> (i32, i32, i32) {
        let split = if self.stacked || self.compact {
            0
        } else {
            self.pilot
        };
        let top = if self.stacked { self.bottom + 62 } else { 0 };
        (split + self.pad, top, self.width - split - 2 * self.pad)
    }

    pub fn row_height(self) -> i32 {
        if self.stacked {
            48
        } else {
            (self.meters - 118) / 7
        }
    }
}

impl Window {
    // Remember each size separately so opening the full library from the mini
    // view never squeezes its controls, and Back restores the same mini view.
    pub(super) unsafe fn switch_mode(&mut self, mode: Mode, defer_pos: bool) -> Option<RECT> {
        let old = MODE.get();
        if old == mode {
            return None;
        }
        if IsIconic(self.hwnd) != 0 {
            MODE.set(mode);
            return None;
        }
        if IsZoomed(self.hwnd) != 0 {
            if mode != Mode::Compact {
                MODE.set(mode);
                return None;
            }
            ShowWindow(self.hwnd, SW_RESTORE);
        }
        let mut rect = RECT::default();
        GetWindowRect(self.hwnd, &mut rect);
        let mut frame = RECT::default();
        AdjustWindowRectExForDpi(&mut frame, STYLE, 0, 0, DPI.get() as _);
        let dx = frame.right - frame.left;
        let dy = frame.bottom - frame.top;
        let sb = if GetWindowLongW(self.hwnd, GWL_STYLE) as u32 & WS_VSCROLL != 0 {
            units(GetSystemMetricsForDpi(SM_CXVSCROLL, DPI.get() as _))
        } else {
            0
        };
        self.sizes[old as usize] = (self.width + sb, self.height);
        MODE.set(mode);
        let mut monitor = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as _,
            ..Default::default()
        };
        if GetMonitorInfoW(
            MonitorFromWindow(self.hwnd, MONITOR_DEFAULTTONEAREST),
            &mut monitor,
        ) == 0
        {
            return None;
        }
        let area = monitor.rcWork;
        let (w, h) = self.sizes[mode as usize];
        let width = (px(w) + dx).min(area.right - area.left);
        let height = (px(h) + dy).min(area.bottom - area.top);
        let left = rect.left.clamp(area.left, area.right - width);
        let top = rect.top.clamp(area.top, area.bottom - height);
        let target = RECT {
            left,
            top,
            right: left + width,
            bottom: top + height,
        };
        if defer_pos {
            self.width = units(width - dx);
            self.height = units(height - dy);
            return Some(target);
        }
        SetWindowPos(
            self.hwnd,
            null_mut(),
            left,
            top,
            width,
            height,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
        self.size();
        None
    }

    fn hint_height(&self, text: &str, span: i32) -> i32 {
        unsafe {
            let dc = GetDC(self.hwnd);
            let old = SelectObject(dc, self.fonts[Font::Small as usize]);
            let mut r = RECT {
                right: px(span) - 2,
                ..Default::default()
            };
            DrawTextW(
                dc,
                wide(text).as_ptr(),
                -1,
                &mut r,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(dc, old);
            ReleaseDC(self.hwnd, dc);
            (units(r.bottom) + 3).max(60)
        }
    }

    pub fn hint_needs_layout(&self, text: &str) -> bool {
        HOME.get()
            .is_some_and(|l| self.hint_height(text, l.pilot - 2 * l.pad) != l.action - 192)
    }

    pub fn home_layout(&mut self, compact: bool, extra_rows: i32, hint: &str) -> HomeLayout {
        // Compute from the unscrolled width first; adding a scrollbar can
        // change the single-column breakpoint or wrap an extra line of text.
        let mut width = self.width;
        unsafe {
            if !is_building() && GetWindowLongW(self.hwnd, GWL_STYLE) as u32 & WS_VSCROLL != 0 {
                width += units(GetSystemMetricsForDpi(SM_CXVSCROLL, DPI.get() as _));
            }
        }
        loop {
            let stacked = !compact && width < 606;
            let pilot = if compact || stacked {
                width
            } else {
                (width * 41 / 100).clamp(268, 460)
            };
            let pad = if pilot < 300 { 14 } else { 22 };
            let action = 192 + self.hint_height(hint, pilot - 2 * pad);
            let reserve = if compact {
                62
            } else if stacked {
                62 + 118 + 7 * 48
            } else {
                0
            };
            let min_bottom = action + 226 + 56 + 46 * extra_rows;
            let bottom = min_bottom.max((self.height - reserve).min(700));
            let meters = if compact || stacked {
                bottom
            } else {
                bottom - 80
            };
            let controls = bottom.min(min_bottom + 48) - 226;
            self.extent = bottom + reserve;
            if !is_building() {
                self.scroll(0);
                self.size();
                if self.width < width {
                    width = self.width;
                    continue;
                }
            }
            let layout = HomeLayout {
                pad,
                pilot,
                action,
                controls,
                bottom,
                meters,
                width,
                stacked,
                compact,
            };
            HOME.set(Some(layout));
            return layout;
        }
    }

    pub fn status(&self, status: &str) {
        if HOME.get().is_none() {
            return;
        }
        let (title, signal) = match status {
            "Шлюз запущен. Ждём консоль" => ("Ждём консоль", Signal::Waiting),
            "Шлюз запущен. Нет новых пакетов" => {
                ("Нет новых пакетов", Signal::Waiting)
            }
            "Ответ шлюза отправлен. Ждём IPv4" => {
                ("Ждём IPv4", Signal::Console)
            }
            "Консоль обнаружена" | "Есть ответы DNS" => {
                (status, Signal::Console)
            }
            "Консоль отправляет UDP" => ("UDP без ответа", Signal::Sending),
            "Не удалось ответить консоли" => {
                ("Ошибка ответа ARP", Signal::Error)
            }
            "Есть обмен UDP в обе стороны" => {
                ("UDP в обе стороны", Signal::Duplex)
            }
            _ => (status, Signal::Off),
        };
        self.set(STATUS, title);
        if SIGNAL.replace(signal) != signal {
            unsafe {
                InvalidateRect(self.hwnd, null(), 0);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Signal {
    Off,
    Waiting,
    Console,
    Sending,
    Duplex,
    Error,
}
thread_local! {
    static SIGNAL: Cell<Signal> = const { Cell::new(Signal::Off) };
}

pub(super) fn home_background(id: i32) -> u32 {
    match id {
        COUNTS | DNS_COUNTS | RATE => {
            if HOME.get().is_some_and(|l| l.compact || l.stacked) {
                BG
            } else {
                PANEL
            }
        }
        HELP if MODE.get() == Mode::Full => BG,
        200..=210 => BG,
        _ => PILOT,
    }
}

pub(super) unsafe fn fill(dc: HDC, r: RECT, bg: u32) {
    SetDCBrushColor(dc, bg);
    FillRect(dc, &r, GetStockObject(DC_BRUSH));
}

pub(super) unsafe fn text(dc: HDC, value: &str, mut r: RECT, face: Font, color: u32, align: u32) {
    let old = SelectObject(dc, FONTS.get()[face as usize]);
    SetTextColor(dc, color);
    DrawTextW(
        dc,
        wide(value).as_ptr(),
        -1,
        &mut r,
        DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX | align,
    );
    SelectObject(dc, old);
}

pub(super) unsafe fn paint_home(dc: HDC, l: HomeLayout, offset: i32, client_bottom: i32) {
    let rect = |x1, y1, x2, y2| RECT {
        left: px(x1),
        top: px(y1) - offset,
        right: px(x2),
        bottom: px(y2) - offset,
    };
    let mut background = rect(0, 0, l.pilot, l.bottom);
    if !l.stacked && !l.compact {
        background.bottom = client_bottom;
    }
    fill(dc, background, PILOT);
    if !l.compact && !l.stacked {
        let (x, _, width) = l.console();
        rounded(
            dc,
            rect(x, l.meters, x + width, l.meters + 62),
            PANEL,
            PANEL,
            9,
        );
    }
    let signal = SIGNAL.get();
    let tone = match signal {
        Signal::Duplex => MINT,
        Signal::Error | Signal::Sending => ERROR,
        _ => ACCENT,
    };
    rounded(dc, rect(l.pad + 1, 155, l.pad + 10, 164), tone, tone, 5);
    let seen = matches!(signal, Signal::Console | Signal::Sending | Signal::Duplex);
    let center = l.pilot / 2;
    let edge = l.pad + 30;
    SetBkMode(dc, TRANSPARENT as _);
    for (x, glyph, label, active) in [
        (edge, "\u{e7fc}", "Консоль", seen),
        (center, "\u{e7f4}", "Шлюз", signal != Signal::Off),
        (l.pilot - edge, "\u{e774}", "UDP", signal == Signal::Duplex),
    ] {
        text(
            dc,
            glyph,
            rect(x - 20, 69, x + 20, 104),
            Font::Station,
            if active { tone } else { DIM },
            DT_CENTER,
        );
        text(
            dc,
            label,
            rect(x - 36, 106, x + 36, 127),
            Font::Small,
            MUTED,
            DT_CENTER,
        );
    }
    for (start, end, active) in [
        (edge, center, seen),
        (center, l.pilot - edge, signal == Signal::Duplex),
    ] {
        if active {
            fill(dc, rect(start + 24, 86, end - 24, 88), tone);
        } else {
            for x in (start + 24..end - 24).step_by(10) {
                fill(dc, rect(x, 86, (x + 6).min(end - 24), 88), TRACK);
            }
        }
    }
}

pub(super) unsafe fn home_button(item: &DRAWITEMSTRUCT) {
    let dc = item.hDC;
    let id = item.CtlID as i32;
    let disabled = item.itemState & ODS_DISABLED != 0;
    let hover = !disabled && HOVER.get() == id;
    let focused = item.itemState & ODS_FOCUS != 0;
    let pressed = item.itemState & ODS_SELECTED != 0;
    let bg = home_background(id);
    let mut r = item.rcItem;
    let name = window_text(item.hwndItem);
    fill(dc, r, bg);
    SetBkMode(dc, TRANSPARENT as _);
    if is_setting(id) {
        let Some((label, value)) = name.split_once('\t') else {
            return;
        };
        fill(
            dc,
            RECT {
                top: r.bottom - 1,
                ..r
            },
            rgb(0x263752),
        );
        r.bottom -= 1;
        if focused || hover || pressed {
            rounded(
                dc,
                r,
                if pressed { FIELD } else { PANEL },
                if focused { ACCENT } else { PANEL },
                6,
            );
        }
        r.left += px(4);
        r.right -= px(4);
        text(
            dc,
            label,
            RECT {
                right: r.right - px(if id == MASK { 184 } else { 140 }),
                ..r
            },
            Font::Small,
            MUTED,
            DT_LEFT,
        );
        text(
            dc,
            "\u{e8c8}",
            RECT {
                left: r.right - px(18),
                ..r
            },
            Font::Icon,
            if hover { ACCENT } else { DIM },
            DT_RIGHT,
        );
        r.right -= px(26);
        text(
            dc,
            value,
            r,
            Font::Ip,
            if hover { ACCENT } else { WHITE },
            DT_RIGHT,
        );
        return;
    }
    let (base, over, fg, glyph) = match id {
        ACTION if RUNNING.get() => (rgb(0x49283b), STOP, rgb(0xffbdc8), "\u{e7e8}"),
        ACTION | INSTALL | ELEVATE => (PRIMARY, rgb(0x3166ec), WHITE, "\u{e7e8}"),
        UPDATE => (rgb(0x164b42), rgb(0x1d6256), rgb(0xdffcf3), "\u{e896}"),
        CHOOSE => (FIELD, BUTTON, WHITE, ""),
        ADD => (bg, BUTTON, ACCENT, "\u{e710}"),
        PING => (bg, BUTTON, ACCENT, "\u{e9d9}"),
        HELP => (bg, BUTTON, ACCENT, "\u{e897}"),
        SETTINGS if MODE.get() == Mode::Compact => (FIELD, BUTTON, ACCENT, "\u{e76c}"),
        SETTINGS => (FIELD, BUTTON, ACCENT, "\u{e76b}"),
        _ => (FIELD, BUTTON, WHITE, ""),
    };
    let face = if matches!(id, ACTION | CHOOSE | INSTALL | RETRY | ELEVATE | UPDATE) {
        Font::Bold
    } else {
        Font::Small
    };
    let color = if disabled && id != CHOOSE { DIM } else { fg };
    let fill = if disabled {
        if base == bg {
            bg
        } else {
            PANEL
        }
    } else if pressed {
        rgb(0x15386d)
    } else if hover {
        over
    } else {
        base
    };
    let border = if focused {
        ACCENT
    } else if id == CHOOSE {
        BORDER
    } else if id == UPDATE && !disabled {
        MINT
    } else {
        fill
    };
    rounded(dc, r, fill, border, 8);
    r.left += px(6);
    r.right -= px(6);
    if id == CHOOSE {
        r.left += px(6);
        if !disabled {
            r.right -= px(6);
            text(dc, "\u{e70d}", r, Font::Icon, MUTED, DT_RIGHT);
            r.right -= px(21);
        }
        text(dc, &name, r, face, color, DT_LEFT);
    } else {
        if !glyph.is_empty() {
            let old = SelectObject(dc, FONTS.get()[face as usize]);
            let label = wide(&name);
            let mut size = SIZE::default();
            GetTextExtentPoint32W(dc, label.as_ptr(), label.len() as i32 - 1, &mut size);
            SelectObject(dc, old);
            let gap = px(21);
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
}
