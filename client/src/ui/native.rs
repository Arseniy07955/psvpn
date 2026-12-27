//! Native controls keep keyboard navigation, clipboard handling and accessibility in Windows.
mod home;
mod tool;
mod transition;
use super::*;
pub(super) use home::Mode;
use home::*;
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    mem::size_of,
    os::windows::ffi::OsStringExt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        OnceLock,
    },
};
pub(super) use tool::CardSpec;
use tool::*;
pub(super) use transition::Transition;
use transition::*;
use windows_sys::Win32::{
    Graphics::{Dwm::*, Gdi::*},
    System::{
        LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW},
        SystemServices::*,
    },
    UI::{
        Controls::{Dialogs::*, *},
        HiDpi::{
            AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, GetSystemMetricsForDpi,
        },
    },
};

type SetWindowThemeFn = unsafe extern "system" fn(HWND, *const u16, *const u16) -> i32;
static COMBO_PROC: AtomicUsize = AtomicUsize::new(0);
static BUTTON_PROC: AtomicUsize = AtomicUsize::new(0);

unsafe fn apply_theme(hwnd: HWND, theme: *const u16) {
    static FN: OnceLock<Option<SetWindowThemeFn>> = OnceLock::new();
    let func = *FN.get_or_init(|| {
        let lib = LoadLibraryW(w!("uxtheme.dll"));
        if lib.is_null() {
            return None;
        }
        let proc = GetProcAddress(lib, c"SetWindowTheme".as_ptr().cast());
        proc.map(|p| std::mem::transmute::<_, SetWindowThemeFn>(p))
    });
    if let Some(f) = func {
        let _ = f(hwnd, theme, null());
    }
}

fn is_combo(id: i32) -> bool {
    matches!(id, ADAPTER | UA | REGION | MTU_MODE)
}
fn is_interactive(id: i32) -> bool {
    is_button(id) || is_combo(id)
}

#[link(name = "user32")]
extern "system" {
    fn OpenClipboard(hwnd: HWND) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(format: u32, mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
}
#[link(name = "kernel32")]
extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut std::ffi::c_void;
    fn GlobalLock(mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    fn GlobalUnlock(mem: *mut std::ffi::c_void) -> i32;
    fn GlobalFree(mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
}

const fn rgb(hex: u32) -> u32 {
    hex.swap_bytes() >> 8
}
const BG: u32 = rgb(0x0b1120);
const PANEL: u32 = rgb(0x152137);
const WHITE: u32 = rgb(0xf2f6ff);
const ACCENT: u32 = rgb(0x9dceff);
const MUTED: u32 = rgb(0xb8c9e1);
const PRIMARY: u32 = rgb(0x235ce1);
const BUTTON: u32 = rgb(0x203859);
const BORDER: u32 = rgb(0x344c6b);
const STOP: u32 = rgb(0x99364d);
const ERROR: u32 = rgb(0xffc499);
pub const LEFT: i32 = 26;
const STYLE: u32 = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VSCROLL;
const COPY_TIMER: usize = 2;

#[derive(Clone, Copy)]
pub enum Event {
    Size,
    Scroll(i32),
    Command(i32, u32),
    Dpi(i32, RECT),
    TransitionDone,
    Tick,
    Quit,
}
thread_local! {
    // Window messages can arrive synchronously in the middle of a control update.
    // Queue user actions, never re-enter the mutable application state from WndProc.
    static EVENTS: RefCell<VecDeque<Event>> = const { RefCell::new(VecDeque::new()) };
    static DPI: Cell<i32> = const { Cell::new(96) };
    static OFFSET: Cell<i32> = const { Cell::new(0) };
    static HOME: Cell<Option<HomeLayout>> = const { Cell::new(None) };
    static MODE: Cell<Mode> = const { Cell::new(Mode::Full) };
    static FONTS: Cell<[HFONT; FONT_COUNT]> = const { Cell::new([null_mut(); FONT_COUNT]) };
    static ALERT: Cell<bool> = const { Cell::new(false) };
    static RUNNING: Cell<bool> = const { Cell::new(false) };
    static HOVER: Cell<i32> = const { Cell::new(0) };
}
fn enqueue(e: Event) {
    EVENTS.with_borrow_mut(|q| q.push_back(e));
}
pub fn next() -> Option<Event> {
    EVENTS.with_borrow_mut(VecDeque::pop_front)
}
fn px(v: i32) -> i32 {
    (v * DPI.get() + 48) / 96
}
fn units(v: i32) -> i32 {
    (v * 96 + DPI.get() / 2) / DPI.get()
}

unsafe fn color(dc: HDC, fg: u32, bg: u32) -> LRESULT {
    SetTextColor(dc, fg);
    SetBkColor(dc, bg);
    SetDCBrushColor(dc, bg);
    GetStockObject(DC_BRUSH) as LRESULT
}
unsafe fn rounded(dc: HDC, r: RECT, bg: u32, border: u32, radius: i32) {
    let brush = SelectObject(dc, GetStockObject(DC_BRUSH));
    let pen = SelectObject(dc, GetStockObject(DC_PEN));
    SetDCBrushColor(dc, bg);
    SetDCPenColor(dc, border);
    RoundRect(
        dc,
        r.left,
        r.top,
        r.right,
        r.bottom,
        px(radius * 2),
        px(radius * 2),
    );
    SelectObject(dc, pen);
    SelectObject(dc, brush);
}
pub(super) unsafe fn paint_rect(_hwnd: HWND, dc: HDC, width_px: i32, height_px: i32) {
    let r = RECT {
        left: 0,
        top: 0,
        right: width_px,
        bottom: height_px,
    };
    fill(dc, r, BG);
    let offset = px(OFFSET.get());
    let (x, y, size) = if let Some(layout) = HOME.get() {
        paint_home(dc, layout, offset, height_px);
        (layout.pad, 17, 34)
    } else if is_tool_active() {
        paint_tool(dc, width_px, height_px, offset);
        let pad = if units(width_px) >= TOOL_WIDE { 20 } else { 18 };
        (pad, 17, 34)
    } else {
        (LEFT, 23, 48)
    };
    let icon = LoadImageW(
        GetModuleHandleW(null()),
        1usize as _,
        IMAGE_ICON,
        px(size),
        px(size),
        LR_SHARED,
    );
    DrawIconEx(
        dc,
        px(x),
        px(y) - offset,
        icon,
        px(size),
        px(size),
        0,
        null_mut(),
        DI_NORMAL,
    );
}
unsafe fn paint(hwnd: HWND, dc: HDC) {
    let mut r = RECT::default();
    GetClientRect(hwnd, &mut r);
    let w = r.right.max(1);
    let h = r.bottom.max(1);
    let mem = CreateCompatibleDC(dc);
    if !mem.is_null() {
        let bm = CreateCompatibleBitmap(dc, w, h);
        if !bm.is_null() {
            let old = SelectObject(mem, bm);
            paint_rect(hwnd, mem, w, h);
            BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bm);
            DeleteDC(mem);
            return;
        }
        DeleteDC(mem);
    }
    paint_rect(hwnd, dc, w, h);
}
unsafe fn list_item(item: &DRAWITEMSTRUCT) {
    if item.CtlType == ODT_LISTBOX && is_tool_active() {
        tool_list_item(item);
        return;
    }
    let combo = item.CtlType == ODT_COMBOBOX;
    let (length, read) = if combo {
        (CB_GETLBTEXTLEN, CB_GETLBTEXT)
    } else {
        (LB_GETTEXTLEN, LB_GETTEXT)
    };
    let dc = item.hDC;
    let mut rect = item.rcItem;
    let selected = item.itemState & ODS_SELECTED != 0;
    fill(dc, rect, PANEL);
    if selected {
        let inner = RECT {
            left: rect.left + px(2),
            top: rect.top + px(1),
            right: rect.right - px(2),
            bottom: rect.bottom - px(1),
        };
        rounded(dc, inner, SEL_BG, SEL_BG, 6);
    }
    if item.itemID == u32::MAX {
        return;
    }
    let size = SendMessageW(item.hwndItem, length, item.itemID as usize, 0);
    if size < 0 {
        return;
    }
    let mut text = vec![0u16; size as usize + 1];
    SendMessageW(
        item.hwndItem,
        read,
        item.itemID as usize,
        text.as_mut_ptr() as _,
    );
    rect.left += px(10);
    rect.right -= px(6);
    SetTextColor(
        dc,
        if item.itemState & ODS_DISABLED != 0 {
            MUTED
        } else {
            WHITE
        },
    );
    SetBkMode(dc, TRANSPARENT as _);
    let old = SelectObject(dc, SendMessageW(item.hwndItem, WM_GETFONT, 0, 0) as _);
    DrawTextW(
        dc,
        text.as_ptr(),
        -1,
        &mut rect,
        DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS,
    );
    SelectObject(dc, old);
}
unsafe fn button(item: &DRAWITEMSTRUCT) {
    if HOME.get().is_some() {
        home_button(item);
        return;
    }
    if is_tool_active() {
        tool_button(item);
        return;
    }
    let dc = item.hDC;
    let id = item.CtlID as i32;
    let disabled = item.itemState & ODS_DISABLED != 0;
    let primary = matches!(id, SAVE | SELECT | COMPARE);
    let hover = HOVER.get() == id;
    let fill = if disabled {
        PANEL
    } else if item.itemState & ODS_SELECTED != 0 {
        rgb(0x15386d)
    } else if primary {
        if hover {
            rgb(0x3166ec)
        } else {
            PRIMARY
        }
    } else if hover {
        rgb(0x2b4b76)
    } else {
        BUTTON
    };
    let border = if item.itemState & ODS_FOCUS != 0 {
        WHITE
    } else if primary {
        fill
    } else {
        BORDER
    };
    let mut r = item.rcItem;
    SetDCBrushColor(dc, BG);
    FillRect(dc, &r, GetStockObject(DC_BRUSH));
    rounded(dc, r, fill, border, 9);
    SetBkMode(dc, TRANSPARENT as _);
    let mut text = wide(&window_text(item.hwndItem));
    let old = SelectObject(dc, SendMessageW(item.hwndItem, WM_GETFONT, 0, 0) as _);
    SetTextColor(
        dc,
        if disabled {
            rgb(0x899cb7)
        } else if id == REMOVE {
            rgb(0xffc7ca)
        } else {
            WHITE
        },
    );
    r.left += px(8);
    r.right -= px(8);
    let flags = DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX | DT_CENTER;
    DrawTextW(dc, text.as_mut_ptr(), -1, &mut r, flags);
    SelectObject(dc, old);
}

unsafe fn paint_combo(hwnd: HWND, dc: HDC) {
    let mut r = RECT::default();
    GetClientRect(hwnd, &mut r);
    let home = HOME.get().is_some();
    let outer = if home { PILOT } else { combo_parent_bg(hwnd) };
    fill(dc, r, outer);
    let id = GetDlgCtrlID(hwnd);
    let disabled = IsWindowEnabled(hwnd) == 0;
    let focused = GetFocus() == hwnd;
    let dropped = SendMessageW(hwnd, CB_GETDROPPEDSTATE, 0, 0) != 0;
    let hover = !disabled && HOVER.get() == id;
    let fill_col = if disabled {
        if outer == PILOT {
            rgb(0x162944)
        } else {
            rgb(0x111a2b)
        }
    } else if hover || dropped {
        BUTTON
    } else if outer == PILOT {
        FIELD
    } else {
        PANEL
    };
    let border = if focused || dropped {
        ACCENT
    } else if disabled {
        DIVIDER
    } else {
        BORDER
    };
    rounded(dc, r, fill_col, border, 8);
    let cur = SendMessageW(hwnd, CB_GETCURSEL, 0, 0);
    if cur >= 0 {
        let len = SendMessageW(hwnd, CB_GETLBTEXTLEN, cur as usize, 0);
        if len >= 0 {
            let mut text = vec![0u16; len as usize + 1];
            SendMessageW(hwnd, CB_GETLBTEXT, cur as usize, text.as_mut_ptr() as _);
            let mut tr = RECT {
                left: r.left + px(11),
                right: r.right - px(30),
                top: r.top,
                bottom: r.bottom,
            };
            let old = SelectObject(dc, SendMessageW(hwnd, WM_GETFONT, 0, 0) as _);
            SetBkMode(dc, TRANSPARENT as _);
            SetTextColor(dc, if disabled { rgb(0x899cb7) } else { WHITE });
            DrawTextW(
                dc,
                text.as_ptr(),
                -1,
                &mut tr,
                DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
            SelectObject(dc, old);
        }
    }
    let cx = r.right - px(16);
    let cy = (r.top + r.bottom) / 2;
    let d = px(4);
    let pen = CreatePen(
        PS_SOLID,
        px(2).max(1),
        if disabled { rgb(0x899cb7) } else { MUTED },
    );
    let old_pen = SelectObject(dc, pen);
    let pts = [
        POINT {
            x: cx - d,
            y: cy - d / 2,
        },
        POINT {
            x: cx,
            y: cy + d / 2,
        },
        POINT {
            x: cx + d,
            y: cy - d / 2,
        },
    ];
    Polyline(dc, pts.as_ptr(), pts.len() as i32);
    SelectObject(dc, old_pen);
    DeleteObject(pen);
}

unsafe extern "system" fn button_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_ERASEBKGND {
        return 1;
    }
    let orig = BUTTON_PROC.load(Ordering::Acquire);
    if orig != 0 {
        CallWindowProcW(
            Some(std::mem::transmute::<
                usize,
                unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
            >(orig)),
            hwnd,
            msg,
            wp,
            lp,
        )
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

unsafe extern "system" fn combo_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => return 1,
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(hwnd, &mut ps);
            paint_combo(hwnd, dc);
            EndPaint(hwnd, &ps);
            return 0;
        }
        WM_PRINT | WM_PRINTCLIENT => {
            paint_combo(hwnd, wp as _);
            return 0;
        }
        WM_SETFOCUS | WM_KILLFOCUS | WM_ENABLE => {
            InvalidateRect(hwnd, null(), 0);
        }
        _ => {}
    }
    let orig = COMBO_PROC.load(Ordering::Acquire);
    let res = if orig != 0 {
        CallWindowProcW(
            Some(std::mem::transmute::<
                usize,
                unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
            >(orig)),
            hwnd,
            msg,
            wp,
            lp,
        )
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    };
    if msg == CB_SETCURSEL {
        InvalidateRect(hwnd, null(), 0);
    }
    res
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => return 1,
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(hwnd, &mut ps);
            paint(hwnd, dc);
            EndPaint(hwnd, &ps);
        }
        WM_PRINTCLIENT => paint(hwnd, wp as _),
        WM_MEASUREITEM if lp != 0 => {
            let item = &mut *(lp as *mut MEASUREITEMSTRUCT);
            let h = if is_tool_active() && item.CtlType == ODT_LISTBOX {
                34
            } else {
                29
            };
            item.itemHeight = px(h) as _;
            return 1;
        }
        WM_DRAWITEM if lp != 0 => {
            let item = &*(lp as *const DRAWITEMSTRUCT);
            match item.CtlType {
                ODT_BUTTON => button(item),
                ODT_COMBOBOX | ODT_LISTBOX => list_item(item),
                _ => return 0,
            }
            return 1;
        }
        WM_CTLCOLORSTATIC => {
            let child = lp as HWND;
            let id = GetDlgCtrlID(child);
            let bg = if HOME.get().is_some() {
                home_background(id)
            } else if is_tool_active() {
                tool_static_bg(hwnd, child, id)
            } else {
                BG
            };
            let fg = match id {
                TITLE | 200 | 210 | STATUS | COUNTS | DNS_COUNTS | DETAIL | 120..=129 => WHITE,
                HINT if ALERT.get() => ERROR,
                104..=105 | 108..=115 => DIM,
                _ => MUTED,
            };
            return color(wp as _, fg, bg);
        }
        WM_CTLCOLOREDIT => {
            let id = GetDlgCtrlID(lp as HWND);
            let bg = if is_tool_active() {
                edit_background(id)
            } else {
                PANEL
            };
            return color(wp as _, WHITE, bg);
        }
        WM_CTLCOLORLISTBOX => return color(wp as _, WHITE, PANEL),
        WM_SETCURSOR => {
            if is_animating() {
                return DefWindowProcW(hwnd, msg, wp, lp);
            }
            let child = wp as HWND;
            let id = if child != hwnd && GetParent(child) == hwnd {
                GetDlgCtrlID(child)
            } else {
                0
            };
            let old = HOVER.replace(id);
            if old != id {
                for n in [old, id] {
                    let target = GetDlgItem(hwnd, n);
                    if is_interactive(n) && !target.is_null() {
                        InvalidateRect(target, null(), 0);
                    }
                }
            }
            if id != 0 && is_interactive(id) && IsWindowEnabled(child) != 0 {
                SetCursor(LoadCursorW(null_mut(), IDC_HAND));
                return 1;
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
        WM_ENTERSIZEMOVE => {
            if is_animating() {
                let _ = tick_transition(hwnd);
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
        WM_GETMINMAXINFO => {
            let m = &mut *(lp as *mut MINMAXINFO);
            m.ptMinTrackSize = POINT {
                x: px(if is_animating() || MODE.get() == Mode::Compact {
                    366
                } else {
                    492
                }),
                y: px(400),
            };
        }
        WM_DPICHANGED if lp != 0 => {
            let dpi = (wp & 0xffff) as i32;
            let rect = *(lp as *const RECT);
            enqueue(Event::Dpi(dpi, rect));
            return 0;
        }
        WM_SIZE if wp != SIZE_MINIMIZED as usize => {
            if !is_animating() && !is_building() {
                enqueue(Event::Size);
            }
        }
        WM_MOUSEWHEEL => enqueue(Event::Scroll(-((wp >> 16) as i16 as i32) * 54 / 120)),
        WM_VSCROLL if lp == 0 => {
            let mut si = SCROLLINFO {
                cbSize: size_of::<SCROLLINFO>() as _,
                fMask: SIF_ALL,
                ..Default::default()
            };
            GetScrollInfo(hwnd, SB_VERT, &mut si);
            let step = match (wp & 0xffff) as i32 {
                SB_LINEUP => -32,
                SB_LINEDOWN => 32,
                SB_PAGEUP => -(si.nPage as i32),
                SB_PAGEDOWN => si.nPage as i32,
                SB_THUMBTRACK | SB_THUMBPOSITION => si.nTrackPos - si.nPos,
                _ => 0,
            };
            if step != 0 {
                enqueue(Event::Scroll(step));
            }
        }
        WM_COMMAND if lp != 0 => {
            let id = (wp & 0xffff) as i32;
            let code = (wp >> 16) as u32;
            if is_tool_active() {
                match (id, code) {
                    (SEARCH | SOURCE | ALIAS, EN_SETFOCUS) | (LIST, LBN_SETFOCUS) => {
                        set_focused_control(hwnd, id)
                    }
                    (SEARCH | SOURCE | ALIAS, EN_KILLFOCUS) | (LIST, LBN_KILLFOCUS) => {
                        set_focused_control(hwnd, 0)
                    }
                    _ => {}
                }
            }
            enqueue(Event::Command(id, code));
        }
        WM_TIMER if wp == TRANSITION_TIMER => {
            tick_transition(hwnd);
            return 0;
        }
        WM_TIMER if wp == COPY_TIMER => {
            KillTimer(hwnd, COPY_TIMER);
            let hint = GetDlgItem(hwnd, CONSOLE_HINT);
            if !hint.is_null() {
                SetWindowTextW(hint, wide(COPY_HINT).as_ptr());
            }
        }
        WM_TIMER => enqueue(Event::Tick),
        WM_CLOSE => enqueue(Event::Quit),
        _ => return DefWindowProcW(hwnd, msg, wp, lp),
    }
    0
}

unsafe fn window_text(h: HWND) -> String {
    let len = GetWindowTextLengthW(h);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; len as usize + 1];
    let n = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as _);
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

#[derive(Clone, Copy)]
pub enum Font {
    Body,
    Bold,
    Heading,
    Ip,
    Small,
    Brand,
    Meter,
    Icon,
    Station,
}
const FONT_COUNT: usize = Font::Station as usize + 1;
pub struct Window {
    pub hwnd: HWND,
    fonts: [HFONT; FONT_COUNT],
    sizes: [(i32, i32); 3],
    children: Vec<(HWND, [i32; 4])>,
    pub width: i32,
    pub height: i32,
    pub(super) extent: i32,
}
impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            KillTimer(self.hwnd, TRANSITION_TIMER);
            destroy_transition();
            DestroyWindow(self.hwnd);
            FONTS.set([null_mut(); FONT_COUNT]);
            for font in self.fonts {
                DeleteObject(font);
            }
        }
    }
}

unsafe fn make_fonts() -> [HFONT; FONT_COUNT] {
    let ui = w!("Segoe UI");
    let mono = w!("Consolas");
    let icons = w!("Segoe MDL2 Assets");
    [
        (15, 400, ui),
        (15, 600, ui),
        (18, 600, ui),
        (22, 600, mono),
        (14, 400, ui),
        (20, 700, ui),
        (15, 400, mono),
        (14, 400, icons),
        (28, 400, icons),
    ]
    .map(|(size, weight, face)| {
        CreateFontW(
            -px(size),
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET as _,
            0,
            0,
            CLEARTYPE_QUALITY as _,
            0,
            face,
        )
    })
}

impl Window {
    pub fn new(compact: bool) -> Result<Self, String> {
        unsafe {
            let mode = if compact { Mode::Compact } else { Mode::Full };
            MODE.set(mode);
            let sizes = [(804, 620), (396, 668), (804, 620)];
            let (initial_width, initial_height) = sizes[mode as usize];
            DPI.set(GetDpiForSystem().max(96) as i32);
            let instance = GetModuleHandleW(null());
            let class = WNDCLASSW {
                lpfnWndProc: Some(proc),
                hInstance: instance,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hIcon: LoadIconW(instance, 1usize as _),
                lpszClassName: w!("PSVPN.Native"),
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                return Err("Windows не зарегистрировала окно PSVPN.".into());
            }
            let mut bounds = RECT {
                right: px(initial_width),
                bottom: px(initial_height),
                ..Default::default()
            };
            AdjustWindowRectExForDpi(&mut bounds, STYLE, 0, 0, DPI.get() as _);
            let mut area = RECT::default();
            SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut area as *mut RECT).cast(), 0);
            let width = (bounds.right - bounds.left).min(area.right - area.left);
            let height = (bounds.bottom - bounds.top).min(area.bottom - area.top);
            let hwnd = CreateWindowExW(
                0,
                class.lpszClassName,
                w!("PSVPN"),
                STYLE,
                (area.left + area.right - width) / 2,
                (area.top + area.bottom - height) / 2,
                width,
                height,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            if hwnd.is_null() {
                return Err("Windows не создала окно PSVPN.".into());
            }
            let win_dpi = GetDpiForWindow(hwnd) as i32;
            if win_dpi > 0 && win_dpi != DPI.get() {
                DPI.set(win_dpi);
                let mut adj = RECT {
                    right: px(initial_width),
                    bottom: px(initial_height),
                    ..Default::default()
                };
                AdjustWindowRectExForDpi(&mut adj, STYLE, 0, 0, DPI.get() as _);
                let w = (adj.right - adj.left).min(area.right - area.left);
                let h = (adj.bottom - adj.top).min(area.bottom - area.top);
                SetWindowPos(
                    hwnd,
                    null_mut(),
                    0,
                    0,
                    w,
                    h,
                    SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as _,
                (&1i32 as *const i32).cast(),
                4,
            );
            apply_theme(hwnd, w!("DarkMode_Explorer"));
            let fonts = make_fonts();
            FONTS.set(fonts);
            let mut win = Self {
                hwnd,
                fonts,
                sizes,
                children: vec![],
                width: initial_width,
                height: initial_height,
                extent: initial_height,
            };
            if fonts.iter().any(|p| p.is_null()) || SetTimer(hwnd, 1, 200, None) == 0 {
                return Err("Не удалось подготовить окно PSVPN.".into());
            }
            win.size();
            Ok(win)
        }
    }
    pub fn set_dpi(&mut self, dpi: i32, rect: RECT) {
        self.finish_transition(false);
        if dpi <= 0 || dpi == DPI.get() {
            return;
        }
        unsafe {
            DPI.set(dpi);
            let next = make_fonts();
            if next.iter().all(|p| !p.is_null()) {
                let old = std::mem::replace(&mut self.fonts, next);
                FONTS.set(next);
                for &(child, _) in &self.children {
                    SendMessageW(child, WM_SETFONT, self.fonts[Font::Body as usize] as _, 0);
                }
                for font in old {
                    DeleteObject(font);
                }
            } else {
                for font in next {
                    if !font.is_null() {
                        DeleteObject(font);
                    }
                }
            }
            SetWindowPos(
                self.hwnd,
                null_mut(),
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
            self.size();
        }
    }
    pub fn size(&mut self) {
        unsafe {
            let mut r = RECT::default();
            GetClientRect(self.hwnd, &mut r);
            self.width = units(r.right);
            self.height = units(r.bottom);
        }
    }
    pub fn get(&self, id: i32) -> HWND {
        unsafe { GetDlgItem(self.hwnd, id) }
    }
    pub fn text(&self, id: i32) -> String {
        unsafe { window_text(self.get(id)) }
    }
    pub fn set(&self, id: i32, value: &str) {
        unsafe {
            let h = self.get(id);
            if !h.is_null() && window_text(h) != value {
                SetWindowTextW(h, wide(value).as_ptr());
            }
        }
    }
    pub fn set_title(&self, value: &str) {
        unsafe {
            if window_text(self.hwnd) != value {
                SetWindowTextW(self.hwnd, wide(value).as_ptr());
            }
        }
    }
    pub fn focus(&self, id: i32) {
        unsafe {
            SetFocus(self.get(id));
        }
    }
    pub fn enable(&self, id: i32, yes: bool) {
        unsafe {
            EnableWindow(self.get(id), yes as _);
        }
    }
    pub fn send(&self, id: i32, msg: u32, a: usize, b: isize) -> isize {
        unsafe { SendMessageW(self.get(id), msg, a, b) }
    }
    pub(super) fn clear(&mut self, mode: Mode, defer_pos: bool) -> Option<RECT> {
        unsafe {
            for (h, _) in self.children.drain(..) {
                DestroyWindow(h);
            }
            HOME.set(None);
            clear_tool();
            HOVER.set(0);
            OFFSET.set(0);
            let target = self.switch_mode(mode, defer_pos);
            if mode == Mode::Tool && !defer_pos {
                self.extent = self.height;
                self.scroll(0);
                self.size();
            }
            target
        }
    }
    pub fn scroll(&self, delta: i32) {
        unsafe {
            let si = SCROLLINFO {
                cbSize: size_of::<SCROLLINFO>() as _,
                fMask: SIF_PAGE | SIF_RANGE | SIF_POS,
                nMax: self.extent - 1,
                nPage: self.height as _,
                nPos: OFFSET.get() + delta,
                ..Default::default()
            };
            OFFSET.set(SetScrollInfo(self.hwnd, SB_VERT, &si, 1));
            for &(child, [x, y, w, h]) in &self.children {
                MoveWindow(child, px(x), px(y - OFFSET.get()), px(w), px(h), 1);
            }
            InvalidateRect(self.hwnd, null(), 0);
        }
    }
    pub fn reveal(&self) {
        if is_animating() {
            return;
        }
        self.reveal_control(unsafe { GetDlgCtrlID(GetFocus()) });
    }
    pub fn reveal_control(&self, id: i32) {
        let h = self.get(id);
        if let Some((_, [_, y, _, height])) = self.children.iter().find(|(c, _)| *c == h) {
            let top = y - OFFSET.get();
            let bottom = top + (*height).min(100);
            if top < 0 {
                self.scroll(top - 12);
            } else if bottom > self.height {
                self.scroll(bottom - self.height + 12);
            }
        }
    }
    pub fn colors(&self, running: bool, alert: bool) {
        unsafe {
            let prev_running = RUNNING.replace(running);
            let prev_alert = ALERT.replace(alert);
            if prev_running != running {
                for id in [ACTION, STATUS] {
                    let h = self.get(id);
                    if !h.is_null() {
                        InvalidateRect(h, null(), 1);
                    }
                }
            }
            if prev_alert != alert {
                let h = self.get(HINT);
                if !h.is_null() {
                    InvalidateRect(h, null(), 1);
                }
            }
        }
    }
    pub fn hover(&self) {
        if is_animating() {
            return;
        }
        unsafe {
            let mut p = POINT::default();
            GetCursorPos(&mut p);
            let h = WindowFromPoint(p);
            let id = if GetParent(h) == self.hwnd {
                GetDlgCtrlID(h)
            } else {
                0
            };
            let old = HOVER.replace(id);
            if old != id {
                for n in [old, id] {
                    if is_interactive(n) && !self.get(n).is_null() {
                        InvalidateRect(self.get(n), null(), 0);
                    }
                }
            }
        }
    }
    fn child(
        &mut self,
        id: i32,
        class: *const u16,
        text: &str,
        style: u32,
        rect: [i32; 4],
        font: Font,
    ) {
        unsafe {
            let [x, y, w, h] = rect;
            let vis = if is_building() { 0 } else { WS_VISIBLE };
            let child = CreateWindowExW(
                0,
                class,
                wide(text).as_ptr(),
                WS_CHILD | vis | style,
                px(x),
                px(y),
                px(w),
                px(h),
                self.hwnd,
                id as _,
                GetModuleHandleW(null()),
                null(),
            );
            self.children.push((child, rect));
            let redraw = if is_building() { 0 } else { 1 };
            SendMessageW(child, WM_SETFONT, self.fonts[font as usize] as _, redraw);
        }
    }
    pub fn valid(&self) -> bool {
        self.children.iter().all(|(h, _)| !h.is_null())
    }
    #[cfg(test)]
    pub fn preview(&self, path: &std::path::Path) {
        unsafe {
            let Some(snap) = capture_window(self.hwnd, &self.children, self.width, self.height, 0)
            else {
                panic!("failed to capture preview");
            };
            let mut data = format!("P6\n{} {}\n255\n", snap.width, snap.height).into_bytes();
            for p in snap.pixels {
                data.extend([(p >> 16) as u8, (p >> 8) as u8, p as u8]);
            }
            std::fs::write(path, data).unwrap();
        }
    }
    pub fn label(&mut self, id: i32, text: &str, r: [i32; 4], font: Font) {
        let style = if r[3] <= 32 {
            SS_ENDELLIPSIS | SS_CENTERIMAGE
        } else {
            SS_LEFT
        } | if matches!(id, DNS_COUNTS | 210) {
            SS_RIGHT
        } else {
            0
        };
        self.child(id, w!("STATIC"), text, style | SS_NOPREFIX, r, font);
    }
    pub fn btn(&mut self, id: i32, text: &str, r: [i32; 4]) {
        self.child(
            id,
            w!("BUTTON"),
            text,
            WS_TABSTOP | BS_OWNERDRAW as u32,
            r,
            Font::Bold,
        );
        unsafe {
            let h = self.get(id);
            let prev = SetWindowLongPtrW(h, GWLP_WNDPROC, button_proc as *const () as isize);
            if prev != 0 && prev != button_proc as *const () as isize {
                BUTTON_PROC.store(prev as usize, Ordering::Release);
            }
        }
    }
    pub fn edit(&mut self, id: i32, r: [i32; 4], max: usize) {
        let style = if id == SOURCE {
            WS_VSCROLL | (ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN) as u32
        } else {
            ES_AUTOHSCROLL as u32
        };
        self.child(id, w!("EDIT"), "", style | WS_TABSTOP, r, Font::Body);
        unsafe {
            apply_theme(self.get(id), w!("DarkMode_Explorer"));
        }
        self.send(id, EM_LIMITTEXT, max, 0);
        self.send(id, EM_SETMARGINS, 3, (px(4) * 65537) as _);
    }
    pub fn combo(
        &mut self,
        id: i32,
        r: [i32; 4],
        names: impl IntoIterator<Item = String>,
        index: usize,
    ) {
        self.child(
            id,
            w!("COMBOBOX"),
            "",
            WS_TABSTOP
                | WS_VSCROLL
                | (CBS_DROPDOWNLIST | CBS_HASSTRINGS | CBS_OWNERDRAWFIXED) as u32,
            r,
            Font::Body,
        );
        let h = self.get(id);
        unsafe {
            let prev = SetWindowLongPtrW(h, GWLP_WNDPROC, combo_proc as *const () as isize);
            if prev != 0 && prev != combo_proc as *const () as isize {
                COMBO_PROC.store(prev as usize, Ordering::Release);
            }
            apply_theme(h, w!("DarkMode_Explorer"));
            let mut info = COMBOBOXINFO {
                cbSize: size_of::<COMBOBOXINFO>() as u32,
                ..Default::default()
            };
            if GetComboBoxInfo(h, &mut info) != 0 && !info.hwndList.is_null() {
                apply_theme(info.hwndList, w!("DarkMode_Explorer"));
            }
        }
        for name in names {
            self.send(id, CB_ADDSTRING, 0, wide(&name).as_ptr() as _);
        }
        self.send(id, CB_SETITEMHEIGHT, usize::MAX, px(35) as _);
        self.send(id, CB_SETCURSEL, index, 0);
    }
    pub fn list(&mut self, r: [i32; 4]) {
        self.child(
            LIST,
            w!("LISTBOX"),
            "",
            WS_TABSTOP
                | WS_VSCROLL
                | (LBS_NOINTEGRALHEIGHT | LBS_NOTIFY | LBS_HASSTRINGS | LBS_OWNERDRAWFIXED) as u32,
            r,
            Font::Body,
        );
        unsafe {
            apply_theme(self.get(LIST), w!("DarkMode_Explorer"));
        }
        self.send(LIST, LB_SETITEMHEIGHT, 0, px(34) as _);
    }
    pub fn confirm(&self, text: &str) -> bool {
        unsafe {
            MessageBoxW(
                self.hwnd,
                wide(text).as_ptr(),
                w!("PSVPN"),
                MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
            ) == IDYES
        }
    }
    pub fn copy_text(&self, text: &str) -> bool {
        unsafe {
            let wide_text = wide(text);
            let bytes = wide_text.len() * 2;
            if OpenClipboard(self.hwnd) == 0 {
                return false;
            }
            EmptyClipboard();
            let mem = GlobalAlloc(0x0002, bytes); // GMEM_MOVEABLE
            if mem.is_null() {
                CloseClipboard();
                return false;
            }
            let dst = GlobalLock(mem).cast::<u16>();
            if dst.is_null() {
                GlobalFree(mem);
                CloseClipboard();
                return false;
            }
            std::ptr::copy_nonoverlapping(wide_text.as_ptr(), dst, wide_text.len());
            GlobalUnlock(mem);
            let ok = !SetClipboardData(CF_UNICODETEXT, mem).is_null();
            if !ok {
                GlobalFree(mem);
            }
            CloseClipboard();
            ok
        }
    }
    pub fn copy_feedback(&self, text: &str) {
        // Live stats refresh the gateway hint independently of the console sheet.
        self.set(CONSOLE_HINT, text);
        unsafe {
            SetTimer(self.hwnd, COPY_TIMER, 1800, None);
        }
    }
    pub fn prompt(&self, title: &str, label: &str, initial: &str) -> Option<String> {
        const EDIT_ID: i32 = 1001;
        const OK_ID: i32 = 1;
        const CANCEL_ID: i32 = 2;
        struct DialogState {
            done: bool,
            ok: bool,
        }
        unsafe extern "system" fn dlg_proc(
            hwnd: HWND,
            msg: u32,
            wp: WPARAM,
            lp: LPARAM,
        ) -> LRESULT {
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DialogState;
            match msg {
                WM_CTLCOLORSTATIC => return color(wp as _, MUTED, BG),
                WM_CTLCOLOREDIT => return color(wp as _, WHITE, FIELD),
                WM_ERASEBKGND => return 1,
                WM_PAINT => {
                    let mut ps = PAINTSTRUCT::default();
                    let dc = BeginPaint(hwnd, &mut ps);
                    let mut r = RECT::default();
                    GetClientRect(hwnd, &mut r);
                    fill(dc, r, BG);
                    rounded(
                        dc,
                        RECT {
                            left: px(18),
                            top: px(42),
                            right: px(362),
                            bottom: px(80),
                        },
                        FIELD,
                        BORDER,
                        8,
                    );
                    EndPaint(hwnd, &ps);
                    return 0;
                }
                WM_DRAWITEM if lp != 0 => {
                    let item = &*(lp as *const DRAWITEMSTRUCT);
                    let dc = item.hDC;
                    let id = item.CtlID as i32;
                    let pressed = item.itemState & ODS_SELECTED != 0;
                    let focused = item.itemState & ODS_FOCUS != 0;
                    let primary = id == OK_ID;
                    let btn_fill = if pressed {
                        rgb(0x15386d)
                    } else if primary {
                        PRIMARY
                    } else {
                        FIELD
                    };
                    let border = if focused {
                        ACCENT
                    } else if primary {
                        btn_fill
                    } else {
                        BORDER
                    };
                    let r = item.rcItem;
                    fill(dc, r, BG);
                    rounded(dc, r, btn_fill, border, 8);
                    SetBkMode(dc, TRANSPARENT as _);
                    let face = if primary { Font::Bold } else { Font::Small };
                    let label = window_text(item.hwndItem);
                    text(dc, &label, r, face, WHITE, DT_CENTER);
                    return 1;
                }
                WM_COMMAND => {
                    let id = (wp & 0xffff) as i32;
                    if !state.is_null() && (id == OK_ID || id == CANCEL_ID) {
                        (*state).ok = id == OK_ID;
                        (*state).done = true;
                        return 0;
                    }
                }
                WM_CLOSE if !state.is_null() => {
                    (*state).done = true;
                    return 0;
                }
                _ => {}
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = WNDCLASSW {
                lpfnWndProc: Some(dlg_proc),
                hInstance: instance,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                lpszClassName: w!("PSVPN.Prompt"),
                ..Default::default()
            };
            RegisterClassW(&class);
            let mut rect = RECT {
                right: px(380),
                bottom: px(152),
                ..Default::default()
            };
            let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
            AdjustWindowRectEx(&mut rect, style, 0, 0);
            let mut parent = RECT::default();
            GetWindowRect(self.hwnd, &mut parent);
            let w = rect.right - rect.left;
            let h = rect.bottom - rect.top;
            let x = parent.left + ((parent.right - parent.left) - w) / 2;
            let y = parent.top + ((parent.bottom - parent.top) - h) / 2;
            let dlg = CreateWindowExW(
                WS_EX_DLGMODALFRAME,
                class.lpszClassName,
                wide(title).as_ptr(),
                style,
                x,
                y,
                w,
                h,
                self.hwnd,
                null_mut(),
                instance,
                null(),
            );
            if dlg.is_null() {
                return None;
            }
            DwmSetWindowAttribute(
                dlg,
                DWMWA_USE_IMMERSIVE_DARK_MODE as _,
                (&1i32 as *const i32).cast(),
                4,
            );
            let mut state = DialogState {
                done: false,
                ok: false,
            };
            SetWindowLongPtrW(dlg, GWLP_USERDATA, &mut state as *mut _ as isize);
            let font = self.fonts[Font::Body as usize];
            let lbl = CreateWindowExW(
                0,
                w!("STATIC"),
                wide(label).as_ptr(),
                WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                px(18),
                px(16),
                px(344),
                px(24),
                dlg,
                null_mut(),
                instance,
                null(),
            );
            SendMessageW(lbl, WM_SETFONT, font as _, 0);
            let edit = CreateWindowExW(
                0,
                w!("EDIT"),
                wide(initial).as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
                px(26),
                px(51),
                px(328),
                px(21),
                dlg,
                EDIT_ID as _,
                instance,
                null(),
            );
            SendMessageW(edit, WM_SETFONT, font as _, 0);
            SendMessageW(edit, EM_LIMITTEXT, 80, 0);
            SendMessageW(edit, EM_SETMARGINS, 3, (px(2) * 65537) as _);
            apply_theme(edit, w!("DarkMode_Explorer"));
            let ok_btn = CreateWindowExW(
                0,
                w!("BUTTON"),
                w!("Сохранить"),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                px(150),
                px(98),
                px(108),
                px(36),
                dlg,
                OK_ID as _,
                instance,
                null(),
            );
            let cancel_btn = CreateWindowExW(
                0,
                w!("BUTTON"),
                w!("Отмена"),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                px(266),
                px(98),
                px(96),
                px(36),
                dlg,
                CANCEL_ID as _,
                instance,
                null(),
            );
            for btn in [ok_btn, cancel_btn] {
                SendMessageW(btn, WM_SETFONT, font as _, 0);
                let prev = SetWindowLongPtrW(btn, GWLP_WNDPROC, button_proc as *const () as isize);
                if prev != 0 && prev != button_proc as *const () as isize {
                    BUTTON_PROC.store(prev as usize, Ordering::Release);
                }
            }
            EnableWindow(self.hwnd, 0);
            ShowWindow(dlg, SW_SHOW);
            SetFocus(edit);
            SendMessageW(edit, EM_SETSEL, 0, -1);
            let mut msg = MSG::default();
            while !state.done && GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                if msg.message == WM_KEYDOWN {
                    if msg.wParam == VK_ESCAPE as usize {
                        state.done = true;
                        break;
                    }
                    if msg.wParam == VK_RETURN as usize {
                        state.ok = true;
                        state.done = true;
                        break;
                    }
                    if msg.wParam == b'A' as usize
                        && GetFocus() == edit
                        && GetKeyState(VK_CONTROL as _) < 0
                    {
                        SendMessageW(edit, EM_SETSEL, 0, -1);
                        continue;
                    }
                }
                if IsDialogMessageW(dlg, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            let result = state.ok.then(|| window_text(edit));
            EnableWindow(self.hwnd, 1);
            SetActiveWindow(self.hwnd);
            DestroyWindow(dlg);
            result
        }
    }
    pub fn pick(&self) -> Option<std::path::PathBuf> {
        unsafe {
            let mut buf = vec![0u16; 32768];
            let mut file = OPENFILENAMEW {
                lStructSize: size_of::<OPENFILENAMEW>() as _,
                hwndOwner: self.hwnd,
                lpstrFilter: w!("Конфигурация JSON\0*.json\0Все файлы\0*.*\0"),
                lpstrFile: buf.as_mut_ptr(),
                nMaxFile: buf.len() as _,
                Flags: OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT,
                ..Default::default()
            };
            if GetOpenFileNameW(&mut file) == 0 {
                return None;
            }
            Some(std::ffi::OsString::from_wide(&buf[..buf.iter().position(|&v| v == 0)?]).into())
        }
    }
}
