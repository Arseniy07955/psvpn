//! Offscreen double-buffered snapshots and interruptible crossfade/resize transitions.
use super::*;
use std::time::Instant;

pub(super) const TRANSITION_TIMER: usize = 3;
const FRAME_MS: u32 = 16;
const FADE_MS: f32 = 210.0;
const RESIZE_MS: f32 = 250.0;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transition {
    None,
    Fade,
    Forward,
    Back,
}

#[derive(Clone)]
pub(super) struct Snapshot {
    pub width: i32,
    pub height: i32,
    pub pixels: Vec<u32>,
}

struct Anim {
    old: Snapshot,
    new: Snapshot,
    old_rect: RECT,
    target_rect: RECT,
    resizing: bool,
    slide_px: i32,
    header_px: i32,
    start: Instant,
    duration_ms: f32,
    last_frame: Snapshot,
}

thread_local! {
    static OVERLAY: Cell<HWND> = const { Cell::new(null_mut()) };
    static ANIM: RefCell<Option<Anim>> = const { RefCell::new(None) };
    static BUILDING: Cell<bool> = const { Cell::new(false) };
    static ACTIVE_ANIM: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn is_animating() -> bool {
    ACTIVE_ANIM.get()
}

pub(super) fn is_building() -> bool {
    BUILDING.get()
}

pub(super) fn set_building(val: bool) {
    BUILDING.set(val);
}

fn colorref_to_rgb(c: u32) -> u32 {
    let r = c & 0xff;
    let g = (c >> 8) & 0xff;
    let b = (c >> 16) & 0xff;
    (r << 16) | (g << 8) | b
}

fn ease_out_cubic(t: f32) -> f32 {
    let inv = 1.0 - t.clamp(0.0, 1.0);
    1.0 - inv * inv * inv
}

fn lerp_i32(a: i32, b: i32, p: f32) -> i32 {
    (a as f32 + (b - a) as f32 * p).round() as i32
}

#[inline]
fn blend_px(a: u32, b: u32, alpha: u32) -> u32 {
    let inv = 256 - alpha;
    let rb =
        (((a & 0x00ff_00ff) * inv + (b & 0x00ff_00ff) * alpha + 0x0080_0080) >> 8) & 0x00ff_00ff;
    let g =
        (((a & 0x0000_ff00) * inv + (b & 0x0000_ff00) * alpha + 0x0000_8000) >> 8) & 0x0000_ff00;
    rb | g
}

fn render_frame(anim: &Anim, dst_w: i32, dst_h: i32, progress: f32) -> Snapshot {
    let w = dst_w.max(1);
    let h = dst_h.max(1);
    let count = (w as usize) * (h as usize);
    let mut out = vec![colorref_to_rgb(BG); count];
    let alpha = (progress.clamp(0.0, 1.0) * 256.0).round() as u32;
    let bg = colorref_to_rgb(BG);
    let old = &anim.old;
    let new = &anim.new;

    if anim.slide_px == 0 && old.width == w && old.height == h && new.width == w && new.height == h
    {
        for i in 0..count {
            out[i] = blend_px(old.pixels[i], new.pixels[i], alpha);
        }
    } else {
        let old_dx_body = lerp_i32(0, -anim.slide_px / 2, progress);
        let new_dx_body = lerp_i32(anim.slide_px, 0, progress);
        for y in 0..h {
            let (old_dx, new_dx) = if y < anim.header_px {
                (0, 0)
            } else {
                (old_dx_body, new_dx_body)
            };
            let row = (y as usize) * (w as usize);
            let old_row_ok = y < old.height;
            let new_row_ok = y < new.height;
            let old_base = (y as usize) * (old.width as usize);
            let new_base = (y as usize) * (new.width as usize);
            for x in 0..w {
                let ox = x - old_dx;
                let nx = x - new_dx;
                let a = if old_row_ok && ox >= 0 && ox < old.width {
                    old.pixels[old_base + ox as usize]
                } else {
                    bg
                };
                let b = if new_row_ok && nx >= 0 && nx < new.width {
                    new.pixels[new_base + nx as usize]
                } else {
                    bg
                };
                out[row + x as usize] = blend_px(a, b, alpha);
            }
        }
    }
    Snapshot {
        width: w,
        height: h,
        pixels: out,
    }
}

unsafe fn blit_snapshot(dc: HDC, snap: &Snapshot) {
    if snap.width <= 0 || snap.height <= 0 || snap.pixels.is_empty() {
        return;
    }
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as _,
            biWidth: snap.width,
            biHeight: -snap.height,
            biPlanes: 1,
            biBitCount: 32,
            ..Default::default()
        },
        ..Default::default()
    };
    SetDIBitsToDevice(
        dc,
        0,
        0,
        snap.width as _,
        snap.height as _,
        0,
        0,
        0,
        snap.height as _,
        snap.pixels.as_ptr().cast(),
        &info,
        DIB_RGB_COLORS,
    );
}

unsafe extern "system" fn overlay_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => return 1,
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(hwnd, &mut ps);
            ANIM.with_borrow(|slot| {
                if let Some(anim) = slot {
                    blit_snapshot(dc, &anim.last_frame);
                }
            });
            EndPaint(hwnd, &ps);
            return 0;
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

unsafe fn ensure_overlay(parent: HWND) -> HWND {
    let existing = OVERLAY.get();
    if !existing.is_null() && IsWindow(existing) != 0 {
        return existing;
    }
    static CLASS: OnceLock<bool> = OnceLock::new();
    let instance = GetModuleHandleW(null());
    CLASS.get_or_init(|| {
        let class = WNDCLASSW {
            lpfnWndProc: Some(overlay_proc),
            hInstance: instance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: w!("PSVPN.Transition"),
            ..Default::default()
        };
        RegisterClassW(&class) != 0
    });
    let hwnd = CreateWindowExW(
        0,
        w!("PSVPN.Transition"),
        w!(""),
        WS_CHILD | WS_DISABLED,
        0,
        0,
        0,
        0,
        parent,
        null_mut(),
        instance,
        null(),
    );
    OVERLAY.set(hwnd);
    hwnd
}

pub(super) fn animations_enabled() -> bool {
    unsafe {
        let mut enabled: i32 = 1;
        let ok = SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&mut enabled as *mut i32).cast(),
            0,
        );
        ok == 0 || enabled != 0
    }
}

pub(super) unsafe fn capture_window(
    hwnd: HWND,
    children: &[(HWND, [i32; 4])],
    width_units: i32,
    height_units: i32,
    offset_units: i32,
) -> Option<Snapshot> {
    let width = px(width_units);
    let height = px(height_units);
    if width <= 0 || height <= 0 {
        return None;
    }
    let dc = CreateCompatibleDC(null_mut());
    if dc.is_null() {
        return None;
    }
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as _,
            biWidth: width,
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut raw_ptr = null_mut();
    let bm = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut raw_ptr, null_mut(), 0);
    if bm.is_null() || raw_ptr.is_null() {
        if !bm.is_null() {
            DeleteObject(bm);
        }
        DeleteDC(dc);
        return None;
    }
    let old = SelectObject(dc, bm);
    paint_rect(hwnd, dc, width, height);
    let offset_px = px(offset_units);
    for &(child, [x, y, _, _]) in children {
        if child.is_null() {
            continue;
        }
        let save = SaveDC(dc);
        SetViewportOrgEx(dc, px(x), px(y) - offset_px, null_mut());
        SendMessageW(
            child,
            WM_PRINT,
            dc as _,
            (PRF_CLIENT | PRF_NONCLIENT | PRF_ERASEBKGND | PRF_CHILDREN) as _,
        );
        RestoreDC(dc, save);
    }
    GdiFlush();
    let len = (width as usize) * (height as usize);
    let slice = std::slice::from_raw_parts(raw_ptr as *const u32, len);
    let pixels = slice.iter().map(|&p| p & 0x00ff_ffff).collect();
    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
    Some(Snapshot {
        width,
        height,
        pixels,
    })
}

pub(crate) struct PendingTransition {
    old: Snapshot,
    old_rect: RECT,
    old_home: bool,
    kind: Transition,
}

impl Window {
    pub(super) fn should_animate(&self, kind: Transition) -> bool {
        if kind == Transition::None || !animations_enabled() {
            return false;
        }
        unsafe { IsWindowVisible(self.hwnd) != 0 && IsIconic(self.hwnd) == 0 }
    }

    pub(crate) fn begin_transition(&mut self, kind: Transition) -> Option<PendingTransition> {
        if !self.should_animate(kind) {
            self.finish_transition(false);
            return None;
        }
        unsafe {
            let old_home = HOME.get().is_some();
            let (old, old_rect) = if let Some(active) = ANIM.with_borrow_mut(Option::take) {
                KillTimer(self.hwnd, TRANSITION_TIMER);
                ACTIVE_ANIM.set(false);
                let mut cur = RECT::default();
                GetWindowRect(self.hwnd, &mut cur);
                (active.last_frame, cur)
            } else {
                let mut cur = RECT::default();
                GetWindowRect(self.hwnd, &mut cur);
                let snap = capture_window(
                    self.hwnd,
                    &self.children,
                    self.width,
                    self.height,
                    OFFSET.get(),
                )?;
                (snap, cur)
            };
            let overlay = ensure_overlay(self.hwnd);
            if overlay.is_null() {
                return None;
            }
            let mut client = RECT::default();
            GetClientRect(self.hwnd, &mut client);
            SetWindowPos(
                overlay,
                HWND_TOP,
                0,
                0,
                client.right,
                client.bottom,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            let dc = GetDC(overlay);
            if !dc.is_null() {
                blit_snapshot(dc, &old);
                ReleaseDC(overlay, dc);
            }
            set_building(true);
            Some(PendingTransition {
                old,
                old_rect,
                old_home,
                kind,
            })
        }
    }

    pub(crate) fn start_transition(
        &mut self,
        pending: PendingTransition,
        target_rect: Option<RECT>,
        focus_id: i32,
    ) {
        unsafe {
            let overlay = ensure_overlay(self.hwnd);
            if overlay.is_null() {
                set_building(false);
                self.finish_transition(true);
                return;
            }
            // Keep overlay strictly on top and reveal newly built controls behind it
            // with SWP_NOREDRAW so none can ever pop above the snapshot or flash white.
            let mut client = RECT::default();
            GetClientRect(self.hwnd, &mut client);
            SetWindowPos(
                overlay,
                HWND_TOP,
                0,
                0,
                client.right,
                client.bottom,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            for &(child, _) in &self.children {
                if !child.is_null() {
                    SetWindowPos(
                        child,
                        overlay,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_NOREDRAW,
                    );
                }
            }
            if focus_id != 0 {
                self.focus(focus_id);
            }
            let new_snap = capture_window(
                self.hwnd,
                &self.children,
                self.width,
                self.height,
                OFFSET.get(),
            );
            set_building(false);
            let Some(new_snap) = new_snap else {
                self.finish_transition(true);
                return;
            };
            let target_rect = target_rect.unwrap_or(pending.old_rect);
            let resizing = pending.old_rect.left != target_rect.left
                || pending.old_rect.top != target_rect.top
                || pending.old_rect.right != target_rect.right
                || pending.old_rect.bottom != target_rect.bottom;
            let new_home = HOME.get().is_some();
            let header_px = if !pending.old_home && !new_home {
                px(TOOL_HEADER)
            } else {
                0
            };
            let slide_px = if resizing {
                0
            } else {
                match pending.kind {
                    Transition::Forward => px(14),
                    Transition::Back => -px(14),
                    _ => 0,
                }
            };
            let duration_ms = if resizing { RESIZE_MS } else { FADE_MS };
            let last_frame = pending.old.clone();
            ANIM.set(Some(Anim {
                old: pending.old,
                new: new_snap,
                old_rect: pending.old_rect,
                target_rect,
                resizing,
                slide_px,
                header_px,
                start: Instant::now(),
                duration_ms,
                last_frame,
            }));
            ACTIVE_ANIM.set(true);
            SetWindowPos(
                overlay,
                HWND_TOP,
                0,
                0,
                client.right,
                client.bottom,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            SetTimer(self.hwnd, TRANSITION_TIMER, FRAME_MS, None);
        }
    }

    pub(crate) fn redraw_all(&self) {
        unsafe {
            RedrawWindow(
                self.hwnd,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
            );
        }
    }

    pub(super) fn finish_transition(&mut self, reveal_children: bool) {
        unsafe {
            let taken = ANIM.with_borrow_mut(Option::take);
            KillTimer(self.hwnd, TRANSITION_TIMER);
            ACTIVE_ANIM.set(false);
            set_building(false);
            if let Some(anim) = taken {
                if anim.resizing && IsZoomed(self.hwnd) == 0 && IsIconic(self.hwnd) == 0 {
                    let r = anim.target_rect;
                    SetWindowPos(
                        self.hwnd,
                        null_mut(),
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
                self.size();
                self.scroll(0);
            }
            let overlay = OVERLAY.get();
            if !overlay.is_null() && IsWindow(overlay) != 0 {
                ShowWindow(overlay, SW_HIDE);
            }
            if reveal_children {
                RedrawWindow(
                    self.hwnd,
                    null(),
                    null_mut(),
                    RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW,
                );
            }
        }
    }
}

pub(super) unsafe fn tick_transition(hwnd: HWND) -> bool {
    let Some(mut anim) = ANIM.with_borrow_mut(Option::take) else {
        KillTimer(hwnd, TRANSITION_TIMER);
        ACTIVE_ANIM.set(false);
        return true;
    };
    let elapsed = anim.start.elapsed().as_secs_f32() * 1000.0;
    let t = (elapsed / anim.duration_ms).clamp(0.0, 1.0);
    let p = ease_out_cubic(t);

    if anim.resizing && IsZoomed(hwnd) == 0 && IsIconic(hwnd) == 0 {
        let l = lerp_i32(anim.old_rect.left, anim.target_rect.left, p);
        let top = lerp_i32(anim.old_rect.top, anim.target_rect.top, p);
        let r = lerp_i32(anim.old_rect.right, anim.target_rect.right, p);
        let b = lerp_i32(anim.old_rect.bottom, anim.target_rect.bottom, p);
        SetWindowPos(
            hwnd,
            null_mut(),
            l,
            top,
            r - l,
            b - top,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }

    let overlay = OVERLAY.get();
    let mut client = RECT::default();
    GetClientRect(hwnd, &mut client);
    let cw = client.right.max(1);
    let ch = client.bottom.max(1);

    if t >= 1.0 {
        KillTimer(hwnd, TRANSITION_TIMER);
        ACTIVE_ANIM.set(false);
        if anim.resizing && IsZoomed(hwnd) == 0 && IsIconic(hwnd) == 0 {
            let r = anim.target_rect;
            SetWindowPos(
                hwnd,
                null_mut(),
                r.left,
                r.top,
                r.right - r.left,
                r.bottom - r.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        if !overlay.is_null() && IsWindow(overlay) != 0 {
            ShowWindow(overlay, SW_HIDE);
        }
        RedrawWindow(
            hwnd,
            null(),
            null_mut(),
            RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW,
        );
        enqueue(Event::TransitionDone);
        return true;
    }

    anim.last_frame = render_frame(&anim, cw, ch, p);
    if !overlay.is_null() && IsWindow(overlay) != 0 {
        SetWindowPos(
            overlay,
            HWND_TOP,
            0,
            0,
            cw,
            ch,
            SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
        let dc = GetDC(overlay);
        if !dc.is_null() {
            blit_snapshot(dc, &anim.last_frame);
            ReleaseDC(overlay, dc);
        }
    }
    ANIM.set(Some(anim));
    false
}

pub(super) unsafe fn destroy_transition() {
    ANIM.set(None);
    ACTIVE_ANIM.set(false);
    set_building(false);
    let overlay = OVERLAY.replace(null_mut());
    if !overlay.is_null() && IsWindow(overlay) != 0 {
        DestroyWindow(overlay);
    }
}
