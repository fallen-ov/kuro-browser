//! Ultra-lightweight native Win32 layered floating tab pill (`WS_EX_LAYERED | WS_EX_TRANSPARENT |
//! WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`).
//! Zero WebView2 overhead (~50 KB RGBA DIB), 144Hz cursor tracking over every website, video,
//! and monitor so dragged tabs move freely in 2D X/Y before snapping or opening on release.

#[cfg(windows)]
mod win_impl {
    use std::cell::RefCell;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const PILL_W: i32 = 276;
    const PILL_H: i32 = 46;
    const PAD: i32 = 5;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_LAYERED: u32 = 0x0008_0000;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;

    const SW_HIDE: i32 = 0;
    const SW_SHOWNOACTIVATE: i32 = 4;
    const HWND_TOPMOST: isize = -1;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const WM_TIMER: u32 = 0x0113;
    const DRAG_TIMER_ID: usize = 1;
    const DRAG_TIMER_MS: u32 = 7; // ~144Hz zero-IPC native cursor tracking
    const VK_LBUTTON: i32 = 0x01;

    const ULW_ALPHA: u32 = 0x0000_0002;
    const AC_SRC_OVER: u8 = 0x00;
    const AC_SRC_ALPHA: u8 = 0x01;
    const DIB_RGB_COLORS: u32 = 0;
    const BI_RGB: u32 = 0;
    const TRANSPARENT: i32 = 1;
    const FW_MEDIUM: i32 = 500;
    const FW_SEMIBOLD: i32 = 600;
    const ANTIALIASED_QUALITY: u32 = 4;
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_VCENTER: u32 = 0x0004;
    const DT_END_ELLIPSIS: u32 = 0x8000;
    const DT_RIGHT: u32 = 0x0002;
    const DT_NOPREFIX: u32 = 0x0800;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Size {
        cx: i32,
        cy: i32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct BlendFunction {
        blend_op: u8,
        blend_flags: u8,
        source_constant_alpha: u8,
        alpha_format: u8,
    }

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        h_br_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: isize,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: isize,
            h_menu: isize,
            h_instance: isize,
            lp_param: *mut core::ffi::c_void,
        ) -> isize;
        fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
        fn GetCursorPos(lp_point: *mut Point) -> i32;
        fn GetAsyncKeyState(vkey: i32) -> i16;
        fn SetTimer(hwnd: isize, n_id_event: usize, u_elapse: u32, lp_timer_func: isize) -> usize;
        fn KillTimer(hwnd: isize, u_id_event: usize) -> i32;
        fn GetDC(hwnd: isize) -> isize;
        fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
        fn UpdateLayeredWindow(
            hwnd: isize,
            hdc_dst: isize,
            ppt_dst: *const Point,
            psize: *const Size,
            hdc_src: isize,
            ppt_src: *const Point,
            cr_key: u32,
            pblend: *const BlendFunction,
            dw_flags: u32,
        ) -> i32;
        fn DrawTextW(
            hdc: isize,
            lpch_text: *const u16,
            cch_text: i32,
            lprc: *mut Rect,
            format: u32,
        ) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn DeleteDC(hdc: isize) -> i32;
        fn CreateDIBSection(
            hdc: isize,
            pbmi: *const BitmapInfo,
            usage: u32,
            ppv_bits: *mut *mut core::ffi::c_void,
            h_section: isize,
            offset: u32,
        ) -> isize;
        fn SelectObject(hdc: isize, h: isize) -> isize;
        fn DeleteObject(ho: isize) -> i32;
        fn CreateFontW(
            c_height: i32,
            c_width: i32,
            c_escapement: i32,
            c_orientation: i32,
            c_weight: i32,
            b_italic: u32,
            b_underline: u32,
            b_strike_out: u32,
            i_char_set: u32,
            i_out_precision: u32,
            i_clip_precision: u32,
            i_quality: u32,
            i_pitch_and_family: u32,
            psz_face_name: *const u16,
        ) -> isize;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
    }

    unsafe extern "system" fn pill_wnd_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        if msg == WM_TIMER && wparam == DRAG_TIMER_ID {
            // Auto-hide fail-safe if mouse button was already released outside WebView
            if (GetAsyncKeyState(VK_LBUTTON) as u16 & 0x8000) == 0 {
                KillTimer(hwnd, DRAG_TIMER_ID);
                ShowWindow(hwnd, SW_HIDE);
                PILL.with(|cell| {
                    if let Ok(mut st) = cell.try_borrow_mut() {
                        st.visible = false;
                    }
                });
                return 0;
            }
            let mut pt = Point { x: 0, y: 0 };
            if GetCursorPos(&mut pt) != 0 {
                SetWindowPos(
                    hwnd,
                    HWND_TOPMOST,
                    pt.x - 36,
                    pt.y - PILL_H / 2,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
            }
            return 0;
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    struct PillState {
        hwnd: isize,
        last_key: String,
        visible: bool,
    }

    thread_local! {
        static PILL: RefCell<PillState> = RefCell::new(PillState {
            hwnd: 0,
            last_key: String::new(),
            visible: false,
        });
    }

    fn ensure_hwnd(st: &mut PillState) -> isize {
        if st.hwnd != 0 {
            return st.hwnd;
        }
        unsafe {
            let hinst = GetModuleHandleW(null());
            let class_name = to_wide("KuroFloatingTabPillClass");
            let wc = WndClassExW {
                cb_size: std::mem::size_of::<WndClassExW>() as u32,
                style: 0,
                lpfn_wnd_proc: pill_wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: 0,
                h_cursor: 0,
                h_br_background: 0,
                lpsz_menu_name: null(),
                lpsz_class_name: class_name.as_ptr(),
                h_icon_sm: 0,
            };
            let _ = RegisterClassExW(&wc);
            let title = to_wide("KuroTabDrag");
            let ex = WS_EX_LAYERED
                | WS_EX_TRANSPARENT
                | WS_EX_TOPMOST
                | WS_EX_TOOLWINDOW
                | WS_EX_NOACTIVATE;
            st.hwnd = CreateWindowExW(
                ex,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                -2000,
                -2000,
                PILL_W,
                PILL_H,
                0,
                0,
                hinst,
                null_mut(),
            );
            st.hwnd
        }
    }

    unsafe fn create_topdown_dib(hdc: isize, w: i32, h: i32) -> (isize, *mut u32) {
        let bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                bi_width: w,
                bi_height: -h, // top-down
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0],
        };
        let mut bits: *mut core::ffi::c_void = null_mut();
        let hbmp = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, 0, 0);
        (hbmp, bits as *mut u32)
    }

    fn composite_text_layer(
        bg: &mut [u32],
        text_mask: &[u32],
        r: u8,
        g: u8,
        b: u8,
        opacity: f32,
    ) {
        for (dst, &src) in bg.iter_mut().zip(text_mask.iter()) {
            let lum = (src & 0xFF) as f32 / 255.0;
            if lum <= 0.004 {
                continue;
            }
            let sa = (lum * opacity).clamp(0.0, 1.0);
            let inv = 1.0 - sa;
            let da = ((*dst >> 24) & 0xFF) as f32 / 255.0;
            let dr = ((*dst >> 16) & 0xFF) as f32;
            let dg = ((*dst >> 8) & 0xFF) as f32;
            let db = (*dst & 0xFF) as f32;

            let out_a = (sa + da * inv).clamp(0.0, 1.0);
            let out_r = (r as f32 * sa + dr * inv).clamp(0.0, 255.0) as u32;
            let out_g = (g as f32 * sa + dg * inv).clamp(0.0, 255.0) as u32;
            let out_b = (b as f32 * sa + db * inv).clamp(0.0, 255.0) as u32;
            let out_a8 = (out_a * 255.0).round().clamp(0.0, 255.0) as u32;
            *dst = (out_a8 << 24) | (out_r << 16) | (out_g << 8) | out_b;
        }
    }

    unsafe fn paint_layered_pill(hwnd: isize, title: &str, mode: &str, pt: Point) {
        let screen_dc = GetDC(0);
        if screen_dc == 0 {
            return;
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        let (hbmp, bits) = create_topdown_dib(screen_dc, PILL_W, PILL_H);
        if mem_dc == 0 || hbmp == 0 || bits.is_null() {
            if hbmp != 0 {
                DeleteObject(hbmp);
            }
            if mem_dc != 0 {
                DeleteDC(mem_dc);
            }
            ReleaseDC(0, screen_dc);
            return;
        }

        let len = (PILL_W * PILL_H) as usize;
        let bg = std::slice::from_raw_parts_mut(bits, len);
        super::render_pill_backdrop(bg, PILL_W, PILL_H, PAD, mode);

        // Render antialiased white title & badge onto a separate black mask DIB, then SrcOver
        // composite so Win32 GDI text gets true per-pixel premultiplied alpha!
        let mask_dc = CreateCompatibleDC(screen_dc);
        let (mask_bmp, mask_bits) = create_topdown_dib(screen_dc, PILL_W, PILL_H);
        if mask_dc != 0 && mask_bmp != 0 && !mask_bits.is_null() {
            let old_mask_bmp = SelectObject(mask_dc, mask_bmp);
            let mask_slice = std::slice::from_raw_parts_mut(mask_bits, len);
            let face = to_wide("Segoe UI");

            // 1. Tab title (left)
            mask_slice.fill(0);
            let font_title = CreateFontW(
                -13,
                0,
                0,
                0,
                FW_MEDIUM,
                0,
                0,
                0,
                1,
                0,
                0,
                ANTIALIASED_QUALITY,
                0,
                face.as_ptr(),
            );
            let old_font = SelectObject(mask_dc, font_title);
            SetBkMode(mask_dc, TRANSPARENT);
            SetTextColor(mask_dc, 0x00FF_FFFF);

            let badge = match mode {
                "dock" => "↙ Вставить",
                "move" => "↔ Окно",
                _ => "↗ Окно",
            };
            let title_clean: String = title.chars().take(36).collect();
            let title_w = to_wide(if title_clean.trim().is_empty() {
                "Вкладка Kuro"
            } else {
                title_clean.trim()
            });
            let mut rc_title = Rect {
                left: PAD + 16,
                top: PAD,
                right: PILL_W - PAD - 88,
                bottom: PILL_H - PAD,
            };
            DrawTextW(
                mask_dc,
                title_w.as_ptr(),
                -1,
                &mut rc_title,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX,
            );
            composite_text_layer(bg, mask_slice, 248, 248, 252, 0.96);

            // 2. Action badge (right)
            mask_slice.fill(0);
            let font_badge = CreateFontW(
                -11,
                0,
                0,
                0,
                FW_SEMIBOLD,
                0,
                0,
                0,
                1,
                0,
                0,
                ANTIALIASED_QUALITY,
                0,
                face.as_ptr(),
            );
            SelectObject(mask_dc, font_badge);
            let badge_w = to_wide(badge);
            let mut rc_badge = Rect {
                left: PILL_W - PAD - 86,
                top: PAD,
                right: PILL_W - PAD - 12,
                bottom: PILL_H - PAD,
            };
            DrawTextW(
                mask_dc,
                badge_w.as_ptr(),
                -1,
                &mut rc_badge,
                DT_SINGLELINE | DT_VCENTER | DT_RIGHT | DT_NOPREFIX,
            );
            if mode == "dock" {
                composite_text_layer(bg, mask_slice, 134, 239, 172, 0.98);
            } else {
                composite_text_layer(bg, mask_slice, 188, 192, 206, 0.88);
            }

            SelectObject(mask_dc, old_font);
            DeleteObject(font_title);
            DeleteObject(font_badge);
            SelectObject(mask_dc, old_mask_bmp);
            DeleteObject(mask_bmp);
            DeleteDC(mask_dc);
        }

        let old_bmp = SelectObject(mem_dc, hbmp);
        let dst_pt = Point {
            x: pt.x - 36,
            y: pt.y - PILL_H / 2,
        };
        let sz = Size {
            cx: PILL_W,
            cy: PILL_H,
        };
        let src_pt = Point { x: 0, y: 0 };
        let blend = BlendFunction {
            blend_op: AC_SRC_OVER,
            blend_flags: 0,
            source_constant_alpha: 255,
            alpha_format: AC_SRC_ALPHA,
        };
        UpdateLayeredWindow(
            hwnd,
            screen_dc,
            &dst_pt,
            &sz,
            mem_dc,
            &src_pt,
            0,
            &blend,
            ULW_ALPHA,
        );
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);

        SelectObject(mem_dc, old_bmp);
        DeleteObject(hbmp);
        DeleteDC(mem_dc);
        ReleaseDC(0, screen_dc);
    }

    pub fn update(title: &str, mode: &str) {
        let mut pt = Point { x: 0, y: 0 };
        if unsafe { GetCursorPos(&mut pt) } == 0 {
            return;
        }
        PILL.with(|cell| {
            let mut st = cell.borrow_mut();
            let hwnd = ensure_hwnd(&mut st);
            if hwnd == 0 {
                return;
            }
            let key = format!("{}|{}", mode, title);
            if !st.visible || st.last_key != key {
                st.last_key = key;
                st.visible = true;
                unsafe {
                    paint_layered_pill(hwnd, title, mode, pt);
                    SetTimer(hwnd, DRAG_TIMER_ID, DRAG_TIMER_MS, 0);
                }
            }
        });
    }

    pub fn hide() {
        PILL.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.hwnd != 0 && st.visible {
                st.visible = false;
                unsafe {
                    KillTimer(st.hwnd, DRAG_TIMER_ID);
                    ShowWindow(st.hwnd, SW_HIDE);
                }
            }
        });
    }
}

/// Renders an anti-aliased premultiplied-BGRA obsidian glass pill backdrop with soft outer shadow,
/// top specular highlight, and mode-aware border (`"dock"` glows emerald-silver; default silver).
pub(crate) fn render_pill_backdrop(buf: &mut [u32], w: i32, h: i32, pad: i32, mode: &str) {
    let fw = w as f32;
    let fh = h as f32;
    let half_w = (fw - (pad * 2) as f32) * 0.5;
    let half_h = (fh - (pad * 2) as f32) * 0.5;
    let cx = fw * 0.5;
    let cy = fh * 0.5;
    let rad = half_h.min(18.0);

    let is_dock = mode == "dock";
    let (br, bg_c, bb, ba): (f32, f32, f32, f32) = if is_dock {
        (134.0, 239.0, 172.0, 0.72)
    } else {
        (245.0, 245.0, 250.0, 0.34)
    };

    for y in 0..h {
        let py = y as f32 + 0.5;
        let v_t = ((py - pad as f32) / (fh - (pad * 2) as f32).max(1.0)).clamp(0.0, 1.0);
        for x in 0..w {
            let px = x as f32 + 0.5;
            // Signed distance to rounded pill box
            let qx = (px - cx).abs() - (half_w - rad);
            let qy = (py - cy).abs() - (half_h - rad);
            let outside = (qx.max(0.0).hypot(qy.max(0.0))) + qx.max(qy).min(0.0) - rad;

            let (mut r, mut g, mut b) = (0.0f32, 0.0f32, 0.0f32);
            let mut a: f32;

            if outside > 0.0 {
                // Soft drop shadow shifted 1.5px down
                let sqx = (px - cx).abs() - (half_w - rad);
                let sqy = (py - (cy + 1.5)).abs() - (half_h - rad);
                let sd = (sqx.max(0.0).hypot(sqy.max(0.0))) + sqx.max(sqy).min(0.0) - rad;
                let shadow_a = (1.0 - (sd / (pad as f32 + 0.5))).clamp(0.0, 1.0);
                a = shadow_a * shadow_a * 0.42;
            } else {
                // Anti-aliased pill edge coverage
                let cov = (-outside).clamp(0.0, 1.0);
                // Subtle obsidian vertical gradient + top specular sheen
                let sheen = (1.0 - v_t) * 14.0;
                r = (if is_dock { 14.0 } else { 18.0 }) + sheen;
                g = (if is_dock { 26.0 } else { 18.0 }) + sheen;
                b = (if is_dock { 22.0 } else { 25.0 }) + sheen;
                a = 0.94 * cov;

                // 1.25px crisp glass border inside rim
                if outside > -1.35 {
                    let border_cov = ((outside + 1.35) / 1.35).clamp(0.0, 1.0) * ba * cov;
                    let inv = 1.0 - border_cov;
                    r = br * border_cov + r * inv;
                    g = bg_c * border_cov + g * inv;
                    b = bb * border_cov + b * inv;
                    a = (border_cov + a * inv).clamp(0.0, 1.0);
                }
            }

            let pr = (r * a).round().clamp(0.0, 255.0) as u32;
            let pg = (g * a).round().clamp(0.0, 255.0) as u32;
            let pb = (b * a).round().clamp(0.0, 255.0) as u32;
            let pa = (a * 255.0).round().clamp(0.0, 255.0) as u32;
            buf[(y * w + x) as usize] = (pa << 24) | (pr << 16) | (pg << 8) | pb;
        }
    }
}

pub fn update_floating_pill(app: &tauri::AppHandle, title: String, mode: String) {
    #[cfg(windows)]
    {
        let _ = app.run_on_main_thread(move || {
            win_impl::update(&title, &mode);
        });
    }
    #[cfg(not(windows))]
    {
        let _ = (app, title, mode);
    }
}

pub fn hide_floating_pill(app: &tauri::AppHandle) {
    #[cfg(windows)]
    {
        let _ = app.run_on_main_thread(|| {
            win_impl::hide();
        });
    }
    #[cfg(not(windows))]
    {
        let _ = app;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pill_backdrop_renders_transparent_corners_and_opaque_obsidian_center() {
        let (w, h, pad) = (276, 46, 5);
        let mut buf = vec![0u32; (w * h) as usize];
        render_pill_backdrop(&mut buf, w, h, pad, "detach");
        let corner_alpha = (buf[0] >> 24) & 0xFF;
        let center_alpha = (buf[((h / 2) * w + (w / 2)) as usize] >> 24) & 0xFF;
        assert!(corner_alpha < 10, "corner should be transparent, got {}", corner_alpha);
        assert!(center_alpha >= 230, "center should be opaque obsidian, got {}", center_alpha);

        let mut dock_buf = vec![0u32; (w * h) as usize];
        render_pill_backdrop(&mut dock_buf, w, h, pad, "dock");
        let dock_center_g = (dock_buf[((h / 2) * w + (w / 2)) as usize] >> 8) & 0xFF;
        let norm_center_g = (buf[((h / 2) * w + (w / 2)) as usize] >> 8) & 0xFF;
        assert!(dock_center_g > norm_center_g, "dock mode should have emerald tint");
    }
}
