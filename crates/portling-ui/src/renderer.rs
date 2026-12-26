use std::collections::HashMap;
use std::hash::{Hash, Hasher};

use portling_core::{
    format_uptime, workspace_service_runner_id, KillPolicy, ManagedServiceStatus, PortEntry,
    ProcessCategory, StoppedProcessRecord, TrustStatus, WinNatDiagnostic, WorkspaceConflict,
};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HINSTANCE, HWND};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_POINT_2F, D2D_RECT_F,
    D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Bitmap, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1SolidColorBrush,
    D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
    D2D1_BITMAP_PROPERTIES, D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_ELLIPSE,
    D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_HWND_RENDER_TARGET_PROPERTIES,
    D2D1_PRESENT_OPTIONS_NONE, D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_DEFAULT,
    D2D1_ROUNDED_RECT, D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE, D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteInlineObject, IDWriteTextFormat, IDWriteTextLayout,
    IDWriteTypography, DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_FEATURE,
    DWRITE_FONT_FEATURE_TAG_TABULAR_FIGURES, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
    DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_WEIGHT_SEMI_BOLD,
    DWRITE_PARAGRAPH_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
    DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_TEXT_ALIGNMENT_TRAILING,
    DWRITE_TEXT_METRICS, DWRITE_TEXT_RANGE, DWRITE_TRIMMING, DWRITE_TRIMMING_GRANULARITY_CHARACTER,
    DWRITE_WORD_WRAPPING_NO_WRAP, DWRITE_WORD_WRAPPING_WRAP,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, GetDIBits, ReleaseDC, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, LoadImageW, HICON, ICONINFO, IMAGE_ICON, LR_DEFAULTCOLOR,
};

use crate::app::{
    display_bind_label, display_process_name, display_row_title, is_elevated_entry, row_badge,
    ActiveInput, AppState, HitTarget, ListRow, PeekState, RectF, RightTab, DEFAULT_PORT_COL_WIDTH,
    LOG_LINE_HEIGHT, POPOVER_WIDTH, TITLEBAR_HEIGHT,
};
use crate::theme::ThemePalette;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum FontKind {
    Ui,
    Mono,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum FontWeightKind {
    Regular,
    SemiBold,
    Bold,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum TextAlign {
    Left,
    Center,
    Right,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct FormatKey {
    kind: FontKind,
    weight: FontWeightKind,
    size_tenths: u16,
    align: TextAlign,
    wrap: bool,
    vcenter: bool,
    tabular: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct LayoutKey {
    text_hash: u64,
    text_len: usize,
    fmt: FormatKey,
    width_tenths: u32,
    height_tenths: u32,
}

pub struct Renderer {
    d2d_factory: ID2D1Factory,
    dwrite_factory: IDWriteFactory,
    tabular_typography: IDWriteTypography,
    rt: Option<ID2D1HwndRenderTarget>,
    brush: Option<ID2D1SolidColorBrush>,
    logo_bitmap: Option<ID2D1Bitmap>,
    formats: HashMap<FormatKey, (IDWriteTextFormat, Option<IDWriteInlineObject>)>,
    layouts: HashMap<LayoutKey, IDWriteTextLayout>,
    dpi: f32,
    pixel_w: u32,
    pixel_h: u32,
}

impl Renderer {
    pub fn new(dpi: f32) -> windows::core::Result<Self> {
        let d2d_factory: ID2D1Factory =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)? };
        let dwrite_factory: IDWriteFactory =
            unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)? };
        let tabular_typography = unsafe { dwrite_factory.CreateTypography()? };
        unsafe {
            tabular_typography.AddFontFeature(DWRITE_FONT_FEATURE {
                nameTag: DWRITE_FONT_FEATURE_TAG_TABULAR_FIGURES,
                parameter: 1,
            })?;
        }

        Ok(Self {
            d2d_factory,
            dwrite_factory,
            tabular_typography,
            rt: None,
            brush: None,
            logo_bitmap: None,
            formats: HashMap::new(),
            layouts: HashMap::new(),
            dpi,
            pixel_w: 0,
            pixel_h: 0,
        })
    }

    pub fn measure_port_column_width(&mut self) -> f32 {
        let fmt = FormatKey {
            kind: FontKind::Mono,
            weight: FontWeightKind::Bold,
            size_tenths: 130,
            align: TextAlign::Left,
            wrap: false,
            vcenter: true,
            tabular: true,
        };
        if let Some(layout) = self.get_layout(":65535", fmt, 200.0, 24.0) {
            let mut metrics = DWRITE_TEXT_METRICS::default();
            if unsafe { layout.GetMetrics(&mut metrics) }.is_ok() {
                let padded = metrics.widthIncludingTrailingWhitespace.ceil() + 4.0;
                return ((padded / 4.0).ceil() * 4.0).max(DEFAULT_PORT_COL_WIDTH);
            }
        }
        DEFAULT_PORT_COL_WIDTH
    }

    pub fn set_dpi(&mut self, dpi: f32) {
        self.dpi = dpi;
        if let Some(ref rt) = self.rt {
            unsafe {
                rt.SetDpi(dpi, dpi);
            }
        }
    }

    pub fn resize(&mut self, pixel_w: u32, pixel_h: u32) {
        self.pixel_w = pixel_w.max(1);
        self.pixel_h = pixel_h.max(1);
        if let Some(ref rt) = self.rt {
            let size = D2D_SIZE_U {
                width: self.pixel_w,
                height: self.pixel_h,
            };
            let _ = unsafe { rt.Resize(&size) };
        }
    }

    fn ensure_target(
        &mut self,
        hwnd: HWND,
        pixel_w: u32,
        pixel_h: u32,
    ) -> windows::core::Result<()> {
        if self.rt.is_some() {
            if pixel_w != self.pixel_w || pixel_h != self.pixel_h {
                self.resize(pixel_w, pixel_h);
            }
            return Ok(());
        }

        self.pixel_w = pixel_w.max(1);
        self.pixel_h = pixel_h.max(1);

        let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: self.dpi,
            dpiY: self.dpi,
            ..Default::default()
        };

        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd,
            pixelSize: D2D_SIZE_U {
                width: self.pixel_w,
                height: self.pixel_h,
            },
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };

        let rt = unsafe {
            self.d2d_factory
                .CreateHwndRenderTarget(&rt_props, &hwnd_props)?
        };
        let brush = unsafe {
            rt.CreateSolidColorBrush(
                &D2D1_COLOR_F {
                    r: 1.0,
                    g: 1.0,
                    b: 1.0,
                    a: 1.0,
                },
                None,
            )?
        };
        let logo_bitmap = load_embedded_logo_bitmap(&rt);
        self.rt = Some(rt);
        self.brush = Some(brush);
        self.logo_bitmap = logo_bitmap;
        Ok(())
    }

    pub fn discard_resources(&mut self) {
        self.logo_bitmap = None;
        self.brush = None;
        self.rt = None;
        self.layouts.clear();
    }

    fn discard_target(&mut self) {
        self.logo_bitmap = None;
        self.brush = None;
        self.rt = None;
    }

    pub fn paint(
        &mut self,
        hwnd: HWND,
        pixel_w: u32,
        pixel_h: u32,
        state: &mut AppState,
        palette: &ThemePalette,
    ) {
        if self.ensure_target(hwnd, pixel_w, pixel_h).is_err() {
            return;
        }

        let scale = self.dpi / 96.0;
        state.window_w = (pixel_w as f32 / scale).max(POPOVER_WIDTH);
        state.window_h = (pixel_h as f32 / scale).max(400.0);
        state.port_col_width = self.measure_port_column_width();

        let Some(rt) = self.rt.clone() else {
            return;
        };
        let Some(brush) = self.brush.clone() else {
            return;
        };

        unsafe {
            rt.SetTextAntialiasMode(if state.acrylic_active && !state.has_left_overlay() {
                D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE
            } else {
                D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE
            });
            rt.BeginDraw();
            rt.Clear(Some(&D2D1_COLOR_F {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.0,
            }));
        }

        let full = RectF::new(0.0, 0.0, state.window_w, state.window_h);
        fill_rect(&rt, &brush, full, palette.bg_surface);

        if state.expanded {
            self.draw_expanded_titlebar(&rt, &brush, state, palette);
            self.draw_right_pane(&rt, &brush, state, palette);
            draw_line(
                &rt,
                &brush,
                POPOVER_WIDTH + 0.5,
                TITLEBAR_HEIGHT,
                POPOVER_WIDTH + 0.5,
                state.window_h,
                palette.border_subtle,
                1.0,
            );
        }

        // Left pane (either active overlay or Ports list)
        let left_area = RectF::new(0.0, state.top_offset(), POPOVER_WIDTH, state.window_h);
        if state.inspector_target.is_some() {
            fill_rect(&rt, &brush, left_area, palette.bg_settings);
            self.draw_inspector(&rt, &brush, state, palette);
        } else if state.history_open {
            fill_rect(&rt, &brush, left_area, palette.bg_settings);
            self.draw_history(&rt, &brush, state, palette);
        } else if state.settings_open {
            fill_rect(&rt, &brush, left_area, palette.bg_settings);
            self.draw_settings(&rt, &brush, state, palette);
        } else {
            self.draw_list_area(&rt, &brush, state, palette);
            self.draw_header(&rt, &brush, state, palette);
            self.draw_footer(&rt, &brush, state, palette);
        }

        self.draw_tooltip(&rt, &brush, state, palette);

        stroke_rounded_rect(
            &rt,
            &brush,
            RectF::new(0.5, 0.5, state.window_w - 0.5, state.window_h - 0.5),
            8.0,
            palette.border_subtle,
            1.0,
        );

        let end_res = unsafe { rt.EndDraw(None, None) };
        if end_res.is_err() {
            self.discard_target();
        }
    }

    fn draw_expanded_titlebar(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let mut title_x = 16.0;
        if let Some(ref bmp) = self.logo_bitmap {
            let logo_rect = D2D_RECT_F {
                left: 14.0,
                top: 9.0,
                right: 36.0,
                bottom: 31.0,
            };
            unsafe {
                rt.DrawBitmap(
                    bmp,
                    Some(&logo_rect),
                    1.0,
                    D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                    None,
                );
            }
            title_x = 42.0;
        }

        self.draw_text(
            rt,
            brush,
            "Portling",
            RectF::new(title_x, 0.0, 140.0, TITLEBAR_HEIGHT),
            FontKind::Ui,
            FontWeightKind::SemiBold,
            13.5,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );
        self.draw_text(
            rt,
            brush,
            "Managed Services and Live Logs",
            RectF::new(140.0, 0.0, state.window_w - 140.0, TITLEBAR_HEIGHT),
            FontKind::Ui,
            FontWeightKind::Regular,
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_secondary,
        );

        let comp_r = state.titlebar_compact_rect();
        fill_rounded_rect(
            rt,
            brush,
            comp_r,
            6.0,
            if state.hovered == HitTarget::TitlebarCompact {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            "Compact",
            comp_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            11.5,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );

        let close_r = state.titlebar_close_rect();
        if state.hovered == HitTarget::TitlebarClose {
            fill_rounded_rect(rt, brush, close_r, 6.0, palette.danger_bg);
        }
        draw_close_icon(
            rt,
            brush,
            (close_r.left + close_r.right) * 0.5,
            (close_r.top + close_r.bottom) * 0.5,
            4.5,
            if state.hovered == HitTarget::TitlebarClose {
                palette.danger
            } else {
                palette.text_secondary
            },
        );

        draw_line(
            rt,
            brush,
            0.0,
            TITLEBAR_HEIGHT - 0.5,
            state.window_w,
            TITLEBAR_HEIGHT - 0.5,
            palette.border_subtle,
            1.0,
        );
    }

    fn draw_right_pane(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let left = state.right_pane_left();
        let right = state.window_w;
        let top = TITLEBAR_HEIGHT;

        // Top section header: Segmented [Services | Workspace] toggle + action button
        let tab_bg = state.right_tab_container_rect();
        fill_rounded_rect(rt, brush, tab_bg, 6.0, palette.bg_input);
        stroke_rounded_rect(rt, brush, tab_bg, 6.0, palette.border_subtle, 1.0);

        let svc_tab_r = state.right_tab_services_rect();
        let ws_tab_r = state.right_tab_workspace_rect();
        let is_svc_tab = state.right_tab == RightTab::Services;

        if is_svc_tab {
            fill_rounded_rect(rt, brush, svc_tab_r, 4.0, palette.accent_soft);
        } else if state.hovered == HitTarget::RightTabServices {
            fill_rounded_rect(rt, brush, svc_tab_r, 4.0, palette.bg_button_hover);
        }

        if !is_svc_tab {
            fill_rounded_rect(rt, brush, ws_tab_r, 4.0, palette.accent_soft);
        } else if state.hovered == HitTarget::RightTabWorkspace {
            fill_rounded_rect(rt, brush, ws_tab_r, 4.0, palette.bg_button_hover);
        }

        let svc_tab_label = format!("Services ({})", state.services.len());
        self.draw_text(
            rt,
            brush,
            &svc_tab_label,
            svc_tab_r,
            FontKind::Ui,
            if is_svc_tab {
                FontWeightKind::SemiBold
            } else {
                FontWeightKind::Regular
            },
            11.5,
            TextAlign::Center,
            false,
            true,
            true,
            if is_svc_tab {
                palette.accent_text
            } else {
                palette.text_secondary
            },
        );
        self.draw_text(
            rt,
            brush,
            "Workspace",
            ws_tab_r,
            FontKind::Ui,
            if !is_svc_tab {
                FontWeightKind::SemiBold
            } else {
                FontWeightKind::Regular
            },
            11.5,
            TextAlign::Center,
            false,
            true,
            false,
            if !is_svc_tab {
                palette.accent_text
            } else {
                palette.text_secondary
            },
        );

        if is_svc_tab {
            let add_r = state.service_promote_btn_rect();
            fill_rounded_rect(
                rt,
                brush,
                add_r,
                6.0,
                if state.hovered == HitTarget::ServicePromoteSelected {
                    palette.accent
                } else {
                    palette.accent_soft
                },
            );
            self.draw_text(
                rt,
                brush,
                "Manage Selected",
                add_r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Center,
                false,
                true,
                false,
                if state.hovered == HitTarget::ServicePromoteSelected {
                    D2D1_COLOR_F {
                        r: 1.0,
                        g: 1.0,
                        b: 1.0,
                        a: 1.0,
                    }
                } else {
                    palette.accent_text
                },
            );

            if state.services.is_empty() {
                self.draw_text(
                    rt,
                    brush,
                    "No managed services yet. Select a dev server on the left and click Manage Selected to supervise it with Windows Job Objects and ConPTY logs.",
                    RectF::new(left + 16.0, top + 64.0, right - 16.0, top + 144.0),
                    FontKind::Ui,
                    FontWeightKind::Regular,
                    12.0,
                    TextAlign::Left,
                    true,
                    false,
                    false,
                    palette.text_secondary,
                );
            } else {
                for (idx, svc) in state.services.iter().take(4).enumerate() {
                    let row = state.service_row_rect(idx);
                    let is_sel =
                        state.selected_service_id.as_deref() == Some(svc.config.id.as_str());
                    let is_hov = matches!(
                        state.hovered,
                        HitTarget::ServiceRow(i)
                            | HitTarget::ServiceStartStop(i)
                            | HitTarget::ServiceRestart(i)
                            | HitTarget::ServiceRemove(i)
                            if i == idx
                    );
                    if is_sel {
                        fill_rounded_rect(rt, brush, row, 6.0, palette.bg_row_selected);
                    } else if is_hov {
                        fill_rounded_rect(rt, brush, row, 6.0, palette.bg_row_hover);
                    }

                    // Status indicator dot
                    let dot_color = match svc.status {
                        ManagedServiceStatus::Running { .. } => palette.success,
                        ManagedServiceStatus::Crashed { .. } => palette.danger,
                        ManagedServiceStatus::Stopped => palette.text_muted,
                    };
                    let dot = D2D1_ELLIPSE {
                        point: D2D_POINT_2F {
                            x: row.left + 12.0,
                            y: (row.top + row.bottom) * 0.5,
                        },
                        radiusX: 4.0,
                        radiusY: 4.0,
                    };
                    unsafe {
                        brush.SetColor(&dot_color);
                        rt.FillEllipse(&dot, brush);
                    }

                    let mut label = svc.config.name.clone();
                    if let Some(p) = svc.config.port {
                        label.push_str(&format!("  :{}", p));
                    }
                    let status_str = match svc.status {
                        ManagedServiceStatus::Running { pid } => format!("PID {}", pid),
                        ManagedServiceStatus::Crashed { exit_code } => {
                            format!("Exit {}", exit_code)
                        }
                        ManagedServiceStatus::Stopped => "Stopped".to_string(),
                    };
                    let ss_r = state.service_start_stop_rect(row);
                    self.draw_text(
                        rt,
                        brush,
                        &label,
                        RectF::new(row.left + 24.0, row.top, ss_r.left - 76.0, row.bottom),
                        FontKind::Ui,
                        FontWeightKind::SemiBold,
                        12.5,
                        TextAlign::Left,
                        false,
                        true,
                        true,
                        palette.text_primary,
                    );
                    self.draw_text(
                        rt,
                        brush,
                        &status_str,
                        RectF::new(ss_r.left - 72.0, row.top, ss_r.left - 8.0, row.bottom),
                        FontKind::Mono,
                        FontWeightKind::Regular,
                        11.0,
                        TextAlign::Right,
                        false,
                        true,
                        true,
                        match svc.status {
                            ManagedServiceStatus::Crashed { .. } => palette.danger_text,
                            ManagedServiceStatus::Running { .. } => palette.success_text,
                            ManagedServiceStatus::Stopped => palette.text_muted,
                        },
                    );

                    // Start / Stop button
                    let ss_hov = state.hovered == HitTarget::ServiceStartStop(idx);
                    let is_running = matches!(svc.status, ManagedServiceStatus::Running { .. });
                    if ss_hov {
                        fill_rounded_rect(
                            rt,
                            brush,
                            ss_r,
                            6.0,
                            if is_running {
                                palette.danger_bg
                            } else {
                                palette.success_bg
                            },
                        );
                    }
                    let scx = (ss_r.left + ss_r.right) * 0.5;
                    let scy = (ss_r.top + ss_r.bottom) * 0.5;
                    if is_running {
                        draw_stop_icon(
                            rt,
                            brush,
                            scx,
                            scy,
                            if ss_hov {
                                palette.danger
                            } else {
                                palette.danger_text
                            },
                        );
                    } else {
                        draw_play_icon(
                            rt,
                            brush,
                            scx,
                            scy,
                            if ss_hov {
                                palette.success
                            } else {
                                palette.success_text
                            },
                        );
                    }

                    // Restart button
                    let rs_r = state.service_restart_rect(row);
                    let rs_hov = state.hovered == HitTarget::ServiceRestart(idx);
                    if rs_hov {
                        fill_rounded_rect(rt, brush, rs_r, 6.0, palette.accent_soft);
                    }
                    draw_refresh_icon(
                        rt,
                        brush,
                        (rs_r.left + rs_r.right) * 0.5,
                        (rs_r.top + rs_r.bottom) * 0.5,
                        if rs_hov {
                            palette.accent_text
                        } else {
                            palette.text_secondary
                        },
                    );

                    // Remove button
                    let rm_r = state.service_remove_rect(row);
                    let rm_hov = state.hovered == HitTarget::ServiceRemove(idx);
                    if rm_hov {
                        fill_rounded_rect(rt, brush, rm_r, 6.0, palette.danger_bg);
                    }
                    draw_close_icon(
                        rt,
                        brush,
                        (rm_r.left + rm_r.right) * 0.5,
                        (rm_r.top + rm_r.bottom) * 0.5,
                        4.0,
                        if rm_hov {
                            palette.danger
                        } else {
                            palette.text_muted
                        },
                    );
                }
            }
        } else {
            self.draw_workspace_panel(rt, brush, state, palette);
        }

        // Divider between services and live log viewer
        let log_top = state.log_toolbar_top();
        draw_line(
            rt,
            brush,
            left,
            log_top - 0.5,
            right,
            log_top - 0.5,
            palette.border_subtle,
            1.0,
        );

        // Log Filter input with focus caret
        let lf = state.log_filter_rect();
        let lf_focused = state.active_input == ActiveInput::LogFilter;
        fill_rounded_rect(rt, brush, lf, 6.0, palette.bg_input);
        stroke_rounded_rect(
            rt,
            brush,
            lf,
            6.0,
            if lf_focused {
                palette.accent
            } else {
                palette.border_subtle
            },
            if lf_focused { 1.5 } else { 1.0 },
        );
        draw_search_icon(
            rt,
            brush,
            lf.left + 12.0,
            (lf.top + lf.bottom) * 0.5,
            palette.text_muted,
        );

        let lf_text_right = if state.log_filter.is_empty() {
            lf.right - 8.0
        } else {
            state.log_clear_filter_rect().left - 4.0
        };
        let lf_text_rect = RectF::new(lf.left + 26.0, lf.top, lf_text_right, lf.bottom);

        if state.log_filter.is_empty() {
            if lf_focused && state.caret_visible {
                draw_line(
                    rt,
                    brush,
                    lf_text_rect.left,
                    lf.top + 6.0,
                    lf_text_rect.left,
                    lf.bottom - 6.0,
                    palette.accent,
                    1.5,
                );
            }
            self.draw_text(
                rt,
                brush,
                "Search live logs",
                RectF::new(
                    lf_text_rect.left + if lf_focused { 4.0 } else { 0.0 },
                    lf_text_rect.top,
                    lf_text_rect.right,
                    lf_text_rect.bottom,
                ),
                FontKind::Ui,
                FontWeightKind::Regular,
                11.5,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_muted,
            );
        } else {
            let fmt = FormatKey {
                kind: FontKind::Ui,
                weight: FontWeightKind::Regular,
                size_tenths: 115,
                align: TextAlign::Left,
                wrap: false,
                vcenter: true,
                tabular: false,
            };
            if let Some(layout) = self.get_layout(
                &state.log_filter,
                fmt,
                lf_text_rect.width(),
                lf_text_rect.height(),
            ) {
                unsafe {
                    brush.SetColor(&palette.text_primary);
                    rt.DrawTextLayout(
                        D2D_POINT_2F {
                            x: lf_text_rect.left,
                            y: lf_text_rect.top,
                        },
                        &layout,
                        brush,
                        D2D1_DRAW_TEXT_OPTIONS_CLIP,
                    );
                    if lf_focused && state.caret_visible {
                        let mut metrics = DWRITE_TEXT_METRICS::default();
                        if layout.GetMetrics(&mut metrics).is_ok() {
                            let cx = (lf_text_rect.left
                                + metrics.widthIncludingTrailingWhitespace
                                + 1.5)
                                .min(lf_text_rect.right - 2.0);
                            draw_line(
                                rt,
                                brush,
                                cx,
                                lf.top + 6.0,
                                cx,
                                lf.bottom - 6.0,
                                palette.accent,
                                1.5,
                            );
                        }
                    }
                }
            }
            let clr = state.log_clear_filter_rect();
            if state.hovered == HitTarget::LogClearFilter {
                fill_rounded_rect(rt, brush, clr, 6.0, palette.bg_button_hover);
            }
            draw_close_icon(
                rt,
                brush,
                (clr.left + clr.right) * 0.5,
                (clr.top + clr.bottom) * 0.5,
                3.6,
                palette.text_secondary,
            );
        }

        // Follow, Copy, Clear toolbar buttons
        let follow_r = state.log_follow_rect();
        fill_rounded_rect(
            rt,
            brush,
            follow_r,
            6.0,
            if state.log_follow {
                palette.accent_soft
            } else if state.hovered == HitTarget::LogToggleFollow {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            "Follow",
            follow_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            11.0,
            TextAlign::Center,
            false,
            true,
            false,
            if state.log_follow {
                palette.accent_text
            } else {
                palette.text_secondary
            },
        );

        let copy_r = state.log_copy_rect();
        fill_rounded_rect(
            rt,
            brush,
            copy_r,
            6.0,
            if state.hovered == HitTarget::LogCopyAll {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            "Copy",
            copy_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            11.0,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );

        let clear_r = state.log_clear_rect();
        fill_rounded_rect(
            rt,
            brush,
            clear_r,
            6.0,
            if state.hovered == HitTarget::LogClear {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            "Clear",
            clear_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            11.0,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_secondary,
        );

        // Virtualized ConPTY Log Viewport
        let vp = state.log_viewport_rect();
        fill_rounded_rect(rt, brush, vp, 8.0, palette.bg_input);
        stroke_rounded_rect(rt, brush, vp, 8.0, palette.border_subtle, 1.0);

        let clip = to_d2d_rect(vp);
        unsafe {
            rt.PushAxisAlignedClip(&clip, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        }

        if state.active_logs.is_empty() {
            let empty_msg = if state.selected_service_id.is_some() {
                "Waiting for output. Start the selected service to stream live ConPTY logs."
            } else {
                "Select or add a managed service above to view live output."
            };
            self.draw_text(
                rt,
                brush,
                empty_msg,
                RectF::new(
                    vp.left + 16.0,
                    vp.top + 16.0,
                    vp.right - 16.0,
                    vp.bottom - 16.0,
                ),
                FontKind::Ui,
                FontWeightKind::Regular,
                12.0,
                TextAlign::Left,
                true,
                false,
                false,
                palette.text_muted,
            );
        } else {
            let first = (state.log_scroll_y / LOG_LINE_HEIGHT).floor() as usize;
            let visible_count = (vp.height() / LOG_LINE_HEIGHT).ceil() as usize + 2;
            let end = (first + visible_count).min(state.active_logs.len());

            for idx in first..end {
                let line = &state.active_logs[idx];
                let y = vp.top + 4.0 + idx as f32 * LOG_LINE_HEIGHT - state.log_scroll_y;
                if y + LOG_LINE_HEIGHT < vp.top || y > vp.bottom {
                    continue;
                }
                let seq_str = format!("{}", line.seq);
                self.draw_text(
                    rt,
                    brush,
                    &seq_str,
                    RectF::new(vp.left + 8.0, y, vp.left + 44.0, y + LOG_LINE_HEIGHT),
                    FontKind::Mono,
                    FontWeightKind::Regular,
                    10.5,
                    TextAlign::Right,
                    false,
                    true,
                    true,
                    palette.text_muted,
                );
                let line_color = if line.is_system {
                    if line.text.contains("crashed") {
                        palette.danger_text
                    } else {
                        palette.accent_text
                    }
                } else {
                    palette.text_primary
                };
                self.draw_text(
                    rt,
                    brush,
                    &line.text,
                    RectF::new(vp.left + 52.0, y, vp.right - 12.0, y + LOG_LINE_HEIGHT),
                    FontKind::Mono,
                    FontWeightKind::Regular,
                    11.0,
                    TextAlign::Left,
                    false,
                    true,
                    false,
                    line_color,
                );
            }
        }

        unsafe {
            rt.PopAxisAlignedClip();
        }
    }

    fn draw_workspace_panel(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let left = state.right_pane_left();
        let right = state.window_w;
        let top = TITLEBAR_HEIGHT;

        // Top-right "Open toml" button
        let open_r = state.workspace_open_btn_rect();
        fill_rounded_rect(
            rt,
            brush,
            open_r,
            6.0,
            if state.hovered == HitTarget::WorkspaceOpenFile {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            "Open toml",
            open_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            11.5,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );

        let Some(ref spec) = state.workspace_spec else {
            let msg = if let Some(ref err) = state.workspace_error {
                err.as_str()
            } else {
                "Open a portling.toml file to inspect dependency order, check port conflicts, and launch a full stack. Commands never run automatically until you review and approve the file."
            };
            self.draw_text(
                rt,
                brush,
                msg,
                RectF::new(left + 16.0, top + 60.0, right - 16.0, top + 116.0),
                FontKind::Ui,
                FontWeightKind::Regular,
                12.0,
                TextAlign::Left,
                true,
                false,
                false,
                if state.workspace_error.is_some() {
                    palette.danger_text
                } else {
                    palette.text_secondary
                },
            );
            let cta = state.workspace_empty_open_btn_rect();
            fill_rounded_rect(
                rt,
                brush,
                cta,
                6.0,
                if state.hovered == HitTarget::WorkspaceOpenFile {
                    palette.accent
                } else {
                    palette.accent_soft
                },
            );
            self.draw_text(
                rt,
                brush,
                "Open portling.toml",
                cta,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                12.0,
                TextAlign::Center,
                false,
                true,
                false,
                if state.hovered == HitTarget::WorkspaceOpenFile {
                    D2D1_COLOR_F {
                        r: 1.0,
                        g: 1.0,
                        b: 1.0,
                        a: 1.0,
                    }
                } else {
                    palette.accent_text
                },
            );
            return;
        };

        let trust = state.workspace_trust.as_ref();
        let is_trusted = trust.is_some_and(TrustStatus::is_trusted);

        if !is_trusted {
            // Mandatory Explicit SHA-256 Trust Gate Card
            let card = state.workspace_trust_card_rect();
            fill_rounded_rect(rt, brush, card, 8.0, palette.bg_input);
            stroke_rounded_rect(rt, brush, card, 8.0, palette.warning_text, 1.0);

            let (gate_title, sha_short) = match trust {
                Some(TrustStatus::HashChanged { current_sha256, .. }) => (
                    "File Modified (Re-approval Required)",
                    &current_sha256[..12],
                ),
                Some(TrustStatus::UntrustedNew { sha256 }) => {
                    ("Trust Approval Required", &sha256[..12])
                }
                _ => ("Trust Approval Required", "unknown"),
            };

            self.draw_text(
                rt,
                brush,
                gate_title,
                RectF::new(
                    card.left + 12.0,
                    card.top + 8.0,
                    card.right - 132.0,
                    card.top + 26.0,
                ),
                FontKind::Ui,
                FontWeightKind::SemiBold,
                12.0,
                TextAlign::Left,
                false,
                true,
                false,
                palette.warning_text,
            );
            let sha_label = format!("SHA-256 {}", sha_short);
            self.draw_text(
                rt,
                brush,
                &sha_label,
                RectF::new(
                    card.right - 130.0,
                    card.top + 8.0,
                    card.right - 12.0,
                    card.top + 26.0,
                ),
                FontKind::Mono,
                FontWeightKind::Regular,
                10.5,
                TextAlign::Right,
                false,
                true,
                true,
                palette.text_muted,
            );

            let path_line = format!("{}  {}", spec.name, spec.file_path.display());
            self.draw_text(
                rt,
                brush,
                &path_line,
                RectF::new(
                    card.left + 12.0,
                    card.top + 28.0,
                    card.right - 12.0,
                    card.top + 46.0,
                ),
                FontKind::Ui,
                FontWeightKind::Regular,
                11.0,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_secondary,
            );

            if let Ok(ordered) = spec.topological_order() {
                for (idx, svc) in ordered.iter().take(3).enumerate() {
                    let y = card.top + 50.0 + idx as f32 * 20.0;
                    let port_part = svc.port.map(|p| format!(":{} ", p)).unwrap_or_default();
                    let preview = format!("{}  {}{}", svc.id, port_part, svc.cmd);
                    self.draw_text(
                        rt,
                        brush,
                        &preview,
                        RectF::new(card.left + 12.0, y, card.right - 12.0, y + 18.0),
                        FontKind::Mono,
                        FontWeightKind::Regular,
                        11.0,
                        TextAlign::Left,
                        false,
                        true,
                        true,
                        palette.text_primary,
                    );
                }
                if ordered.len() > 3 {
                    let more = format!("+{} more service(s) in portling.toml", ordered.len() - 3);
                    self.draw_text(
                        rt,
                        brush,
                        &more,
                        RectF::new(
                            card.left + 12.0,
                            card.top + 110.0,
                            card.right - 156.0,
                            card.top + 128.0,
                        ),
                        FontKind::Ui,
                        FontWeightKind::Regular,
                        10.5,
                        TextAlign::Left,
                        false,
                        true,
                        false,
                        palette.text_muted,
                    );
                }
            }

            let approve_r = state.workspace_approve_btn_rect();
            self.draw_text(
                rt,
                brush,
                "Review commands above before trusting",
                RectF::new(
                    card.left + 12.0,
                    approve_r.top,
                    approve_r.left - 8.0,
                    approve_r.bottom,
                ),
                FontKind::Ui,
                FontWeightKind::Regular,
                11.0,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_muted,
            );
            fill_rounded_rect(
                rt,
                brush,
                approve_r,
                6.0,
                if state.hovered == HitTarget::WorkspaceApproveTrust {
                    palette.accent
                } else {
                    palette.accent_soft
                },
            );
            self.draw_text(
                rt,
                brush,
                "Approve and Trust",
                approve_r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Center,
                false,
                true,
                false,
                if state.hovered == HitTarget::WorkspaceApproveTrust {
                    D2D1_COLOR_F {
                        r: 1.0,
                        g: 1.0,
                        b: 1.0,
                        a: 1.0,
                    }
                } else {
                    palette.accent_text
                },
            );
            return;
        }

        // Trusted Workspace Header Strip
        let start_r = state.workspace_start_btn_rect();
        let header_text = state
            .workspace_status
            .as_deref()
            .unwrap_or(spec.name.as_str());
        self.draw_text(
            rt,
            brush,
            header_text,
            RectF::new(
                left + 16.0,
                top + 48.0,
                (start_r.left - 8.0).max(left + 64.0),
                top + 76.0,
            ),
            FontKind::Ui,
            FontWeightKind::SemiBold,
            12.5,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );

        // Start Stack icon button (green)
        let start_hov = state.hovered == HitTarget::WorkspaceStartStack && !state.workspace_busy;
        fill_rounded_rect(
            rt,
            brush,
            start_r,
            6.0,
            if state.workspace_busy {
                palette.bg_button
            } else if start_hov {
                palette.success_bg
            } else {
                palette.bg_button
            },
        );
        draw_play_icon(
            rt,
            brush,
            (start_r.left + start_r.right) * 0.5,
            (start_r.top + start_r.bottom) * 0.5,
            if state.workspace_busy {
                palette.text_muted
            } else if start_hov {
                palette.success
            } else {
                palette.success_text
            },
        );

        // Stop Stack icon button (red)
        let stop_r = state.workspace_stop_btn_rect();
        let stop_hov = state.hovered == HitTarget::WorkspaceStopStack;
        fill_rounded_rect(
            rt,
            brush,
            stop_r,
            6.0,
            if stop_hov {
                palette.danger_bg
            } else {
                palette.bg_button
            },
        );
        draw_stop_icon(
            rt,
            brush,
            (stop_r.left + stop_r.right) * 0.5,
            (stop_r.top + stop_r.bottom) * 0.5,
            if stop_hov {
                palette.danger
            } else {
                palette.danger_text
            },
        );

        // Revoke Trust icon button (amber shield-off)
        let revoke_r = state.workspace_revoke_btn_rect();
        let revoke_hov = state.hovered == HitTarget::WorkspaceRevokeTrust;
        fill_rounded_rect(
            rt,
            brush,
            revoke_r,
            6.0,
            if revoke_hov {
                palette.warning_bg
            } else {
                palette.bg_button
            },
        );
        draw_revoke_shield_icon(
            rt,
            brush,
            (revoke_r.left + revoke_r.right) * 0.5,
            (revoke_r.top + revoke_r.bottom) * 0.5,
            if revoke_hov {
                palette.warning_text
            } else {
                palette.text_secondary
            },
        );

        // Ordered Topological Services List (up to 3 rows)
        if let Ok(ordered) = spec.topological_order() {
            for (idx, svc) in ordered.iter().take(3).enumerate() {
                let row = state.workspace_service_row_rect(idx);
                let runner_id = workspace_service_runner_id(&spec.name, &svc.id);
                let is_sel = state.selected_service_id.as_deref() == Some(runner_id.as_str());
                let is_hov = matches!(
                    state.hovered,
                    HitTarget::WorkspaceSelectService(i)
                        | HitTarget::WorkspaceResolveConflict(i)
                        if i == idx
                );
                if is_sel {
                    fill_rounded_rect(rt, brush, row, 6.0, palette.bg_row_selected);
                } else if is_hov {
                    fill_rounded_rect(rt, brush, row, 6.0, palette.bg_row_hover);
                }

                let status = state.workspace_service_status(&svc.id);
                let dot_color = match status {
                    ManagedServiceStatus::Running { .. } => palette.success,
                    ManagedServiceStatus::Crashed { .. } => palette.danger,
                    ManagedServiceStatus::Stopped => palette.text_muted,
                };
                let dot = D2D1_ELLIPSE {
                    point: D2D_POINT_2F {
                        x: row.left + 12.0,
                        y: (row.top + row.bottom) * 0.5,
                    },
                    radiusX: 4.0,
                    radiusY: 4.0,
                };
                unsafe {
                    brush.SetColor(&dot_color);
                    rt.FillEllipse(&dot, brush);
                }

                let mut label = svc.name.clone();
                if let Some(p) = svc.port {
                    label.push_str(&format!("  :{}", p));
                }
                let conflict = state.workspace_service_conflict(&svc.id);
                let right_limit = if conflict.is_some() {
                    state.workspace_resolve_btn_rect(row).left - 8.0
                } else {
                    row.right - 80.0
                };

                self.draw_text(
                    rt,
                    brush,
                    &label,
                    RectF::new(row.left + 24.0, row.top, right_limit, row.bottom),
                    FontKind::Ui,
                    FontWeightKind::SemiBold,
                    12.0,
                    TextAlign::Left,
                    false,
                    true,
                    true,
                    palette.text_primary,
                );

                if let Some(c) = conflict {
                    let res_r = state.workspace_resolve_btn_rect(row);
                    let res_hov = state.hovered == HitTarget::WorkspaceResolveConflict(idx);
                    fill_rounded_rect(
                        rt,
                        brush,
                        res_r,
                        6.0,
                        if res_hov {
                            palette.danger_bg
                        } else {
                            palette.warning_bg
                        },
                    );
                    let btn_label = match c {
                        WorkspaceConflict::PortOccupied { port, .. } => format!("Stop :{}", port),
                        WorkspaceConflict::WinNatBlocked { .. } => "WinNAT".to_string(),
                    };
                    self.draw_text(
                        rt,
                        brush,
                        &btn_label,
                        res_r,
                        FontKind::Mono,
                        FontWeightKind::SemiBold,
                        10.5,
                        TextAlign::Center,
                        false,
                        true,
                        true,
                        if res_hov {
                            palette.danger_text
                        } else {
                            palette.warning_text
                        },
                    );
                } else {
                    let meta = match status {
                        ManagedServiceStatus::Running { pid } => format!("PID {}", pid),
                        ManagedServiceStatus::Crashed { exit_code } => {
                            format!("Exit {}", exit_code)
                        }
                        ManagedServiceStatus::Stopped => {
                            if svc.depends_on.is_empty() {
                                "Ready".to_string()
                            } else {
                                format!("after {}", svc.depends_on.join(", "))
                            }
                        }
                    };
                    self.draw_text(
                        rt,
                        brush,
                        &meta,
                        RectF::new(row.right - 88.0, row.top, row.right - 8.0, row.bottom),
                        FontKind::Mono,
                        FontWeightKind::Regular,
                        10.5,
                        TextAlign::Right,
                        false,
                        true,
                        true,
                        match status {
                            ManagedServiceStatus::Running { .. } => palette.success_text,
                            ManagedServiceStatus::Crashed { .. } => palette.danger_text,
                            ManagedServiceStatus::Stopped => palette.text_muted,
                        },
                    );
                }
            }
        }
    }

    fn draw_header(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let search_rect = state.search_box_rect();
        let search_focused = state.active_input == ActiveInput::MainSearch;
        fill_rounded_rect(rt, brush, search_rect, 6.0, palette.bg_input);
        let search_border = if search_focused
            || !state.search_query.is_empty()
            || state.hovered == HitTarget::SearchBox
        {
            palette.accent
        } else {
            palette.border_subtle
        };
        stroke_rounded_rect(
            rt,
            brush,
            search_rect,
            6.0,
            search_border,
            if search_focused { 1.5 } else { 1.0 },
        );

        draw_search_icon(
            rt,
            brush,
            26.0,
            (search_rect.top + search_rect.bottom) * 0.5,
            if search_focused {
                palette.accent_text
            } else {
                palette.text_muted
            },
        );

        let text_right = if state.search_query.is_empty() {
            search_rect.right - 12.0
        } else {
            state.clear_search_rect().left - 4.0
        };
        let text_rect = RectF::new(40.0, search_rect.top, text_right, search_rect.bottom);

        if state.search_query.is_empty() {
            // Render visible blinking caret immediately on focus even when empty!
            if search_focused && state.caret_visible {
                draw_line(
                    rt,
                    brush,
                    text_rect.left,
                    search_rect.top + 8.0,
                    text_rect.left,
                    search_rect.bottom - 8.0,
                    palette.accent,
                    1.5,
                );
            }
            self.draw_text(
                rt,
                brush,
                "Filter port, process, project, or orphaned",
                RectF::new(
                    text_rect.left + if search_focused { 4.0 } else { 0.0 },
                    text_rect.top,
                    text_rect.right,
                    text_rect.bottom,
                ),
                FontKind::Ui,
                FontWeightKind::Regular,
                12.5,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_muted,
            );
        } else {
            let fmt = FormatKey {
                kind: FontKind::Ui,
                weight: FontWeightKind::Regular,
                size_tenths: 125,
                align: TextAlign::Left,
                wrap: false,
                vcenter: true,
                tabular: false,
            };
            if let Some(layout) = self.get_layout(
                &state.search_query,
                fmt,
                text_rect.width(),
                text_rect.height(),
            ) {
                unsafe {
                    brush.SetColor(&palette.text_primary);
                    rt.DrawTextLayout(
                        D2D_POINT_2F {
                            x: text_rect.left,
                            y: text_rect.top,
                        },
                        &layout,
                        brush,
                        D2D1_DRAW_TEXT_OPTIONS_CLIP,
                    );
                    if search_focused && state.caret_visible {
                        let mut metrics = DWRITE_TEXT_METRICS::default();
                        if layout.GetMetrics(&mut metrics).is_ok() {
                            let caret_x =
                                (text_rect.left + metrics.widthIncludingTrailingWhitespace + 1.5)
                                    .min(text_rect.right - 2.0);
                            draw_line(
                                rt,
                                brush,
                                caret_x,
                                search_rect.top + 8.0,
                                caret_x,
                                search_rect.bottom - 8.0,
                                palette.accent,
                                1.5,
                            );
                        }
                    }
                }
            }

            let clear_rect = state.clear_search_rect();
            if state.hovered == HitTarget::ClearSearch {
                fill_rounded_rect(rt, brush, clear_rect, 6.0, palette.bg_button_hover);
            }
            draw_close_icon(
                rt,
                brush,
                (clear_rect.left + clear_rect.right) * 0.5,
                (clear_rect.top + clear_rect.bottom) * 0.5,
                4.0,
                if state.hovered == HitTarget::ClearSearch {
                    palette.text_primary
                } else {
                    palette.text_secondary
                },
            );
        }

        let seg_bg = state.mode_container_rect();
        fill_rounded_rect(rt, brush, seg_bg, 6.0, palette.bg_input);
        stroke_rounded_rect(rt, brush, seg_bg, 6.0, palette.border_subtle, 1.0);

        let dev_rect = state.mode_dev_rect();
        let all_rect = state.mode_all_rect();

        if !state.show_all {
            fill_rounded_rect(rt, brush, dev_rect, 4.0, palette.accent_soft);
        } else if state.hovered == HitTarget::ModeDev {
            fill_rounded_rect(rt, brush, dev_rect, 4.0, palette.bg_button_hover);
        }

        if state.show_all {
            fill_rounded_rect(rt, brush, all_rect, 4.0, palette.accent_soft);
        } else if state.hovered == HitTarget::ModeAll {
            fill_rounded_rect(rt, brush, all_rect, 4.0, palette.bg_button_hover);
        }

        self.draw_text(
            rt,
            brush,
            "Dev",
            dev_rect,
            FontKind::Ui,
            if !state.show_all {
                FontWeightKind::SemiBold
            } else {
                FontWeightKind::Regular
            },
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            if !state.show_all {
                palette.accent_text
            } else {
                palette.text_secondary
            },
        );
        self.draw_text(
            rt,
            brush,
            "All",
            all_rect,
            FontKind::Ui,
            if state.show_all {
                FontWeightKind::SemiBold
            } else {
                FontWeightKind::Regular
            },
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            if state.show_all {
                palette.accent_text
            } else {
                palette.text_secondary
            },
        );

        let ltop = state.list_top();
        draw_line(
            rt,
            brush,
            0.0,
            ltop - 0.5,
            POPOVER_WIDTH,
            ltop - 0.5,
            palette.border_subtle,
            1.0,
        );
    }

    fn draw_list_area(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let ltop = state.list_top();
        let lbot = state.list_bottom();
        let clip = D2D_RECT_F {
            left: 0.0,
            top: ltop,
            right: POPOVER_WIDTH,
            bottom: lbot,
        };
        unsafe {
            rt.PushAxisAlignedClip(&clip, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        }

        let rows = state.visible_rows();
        if rows.is_empty() {
            if let Some(diag) = state.active_winnat_diagnostic() {
                self.draw_winnat_card(rt, brush, state, &diag, palette);
            } else {
                self.draw_empty_state(rt, brush, state, palette);
            }
        } else {
            for (idx, item) in rows.iter().enumerate() {
                let row = state.row_rect(idx);
                if row.bottom < ltop || row.top > lbot {
                    continue;
                }
                match item {
                    ListRow::Live(entry) => {
                        self.draw_port_row(rt, brush, state, idx, entry, row, palette);
                    }
                    ListRow::PinnedOffline { port, relaunch } => {
                        self.draw_offline_pinned_row(
                            rt,
                            brush,
                            state,
                            idx,
                            *port,
                            relaunch.as_deref(),
                            row,
                            palette,
                        );
                    }
                }
            }
        }

        unsafe {
            rt.PopAxisAlignedClip();
        }

        if let Some(thumb) = state.scrollbar_thumb_rect() {
            let color = if state.dragging_scrollbar || state.hovered == HitTarget::ScrollbarThumb {
                palette.scrollbar_thumb_hover
            } else {
                palette.scrollbar_thumb
            };
            fill_rounded_rect(rt, brush, thumb, 3.0, color);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_offline_pinned_row(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        idx: usize,
        port: u16,
        relaunch: Option<&StoppedProcessRecord>,
        row: RectF,
        palette: &ThemePalette,
    ) {
        let is_selected = idx == state.selected_index;
        let is_hov = matches!(state.hovered, HitTarget::Row(i) if i == idx)
            || state.hovered == HitTarget::RowRelaunchOffline(port)
            || state.hovered == HitTarget::RowUnpinOffline(port);

        if is_selected {
            fill_rounded_rect(rt, brush, row, 8.0, palette.bg_row_selected);
        } else if is_hov {
            fill_rounded_rect(rt, brush, row, 8.0, palette.bg_row_hover);
        }

        let cols = state.row_columns(row);
        let port_text = format!(":{}", port);
        self.draw_text(
            rt,
            brush,
            &port_text,
            cols.port,
            FontKind::Mono,
            FontWeightKind::Bold,
            13.0,
            TextAlign::Left,
            false,
            true,
            true,
            palette.text_muted,
        );

        let title = relaunch
            .and_then(|r| r.project_label.clone())
            .or_else(|| relaunch.map(|r| display_process_name(&r.process_name).to_string()))
            .unwrap_or_else(|| "Pinned port".to_string());
        self.draw_text(
            rt,
            brush,
            &title,
            cols.name,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            13.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_secondary,
        );

        let pill_w = 56.0;
        let pill_rect = RectF::new(
            cols.badge.right - pill_w,
            cols.badge.top + 1.0,
            cols.badge.right,
            cols.badge.bottom - 1.0,
        );
        fill_rounded_rect(rt, brush, pill_rect, 4.0, palette.bg_badge_neutral);
        self.draw_text(
            rt,
            brush,
            "Offline",
            pill_rect,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            10.5,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_muted,
        );

        let detail = if relaunch.is_some() {
            "Stopped recently"
        } else {
            "Not listening"
        };
        self.draw_text(
            rt,
            brush,
            detail,
            cols.detail_addr,
            FontKind::Ui,
            FontWeightKind::Regular,
            11.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_muted,
        );

        if relaunch.is_some() {
            let hov = state.hovered == HitTarget::RowRelaunchOffline(port);
            if hov {
                fill_rounded_rect(rt, brush, cols.slot_folder, 6.0, palette.success_bg);
            }
            draw_play_icon(
                rt,
                brush,
                (cols.slot_folder.left + cols.slot_folder.right) * 0.5,
                (cols.slot_folder.top + cols.slot_folder.bottom) * 0.5,
                if hov {
                    palette.success
                } else {
                    palette.success_text
                },
            );
        }

        let unpin_hov = state.hovered == HitTarget::RowUnpinOffline(port);
        if unpin_hov {
            fill_rounded_rect(rt, brush, cols.slot_end, 6.0, palette.bg_button_hover);
        }
        draw_close_icon(
            rt,
            brush,
            (cols.slot_end.left + cols.slot_end.right) * 0.5,
            (cols.slot_end.top + cols.slot_end.bottom) * 0.5,
            4.0,
            if unpin_hov {
                palette.text_primary
            } else {
                palette.text_muted
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_port_row(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        idx: usize,
        entry: &PortEntry,
        row: RectF,
        palette: &ThemePalette,
    ) {
        let is_selected = idx == state.selected_index;
        let is_row_hovered = matches!(
            state.hovered,
            HitTarget::Row(i)
                | HitTarget::RowName(i)
                | HitTarget::RowOpen(i)
                | HitTarget::RowCopy(i)
                | HitTarget::RowFolder(i)
                | HitTarget::RowKill(i)
                | HitTarget::RowElevate(i)
                | HitTarget::RowProtected(i)
                if i == idx
        );

        if is_selected {
            fill_rounded_rect(rt, brush, row, 8.0, palette.bg_row_selected);
        } else if is_row_hovered {
            fill_rounded_rect(rt, brush, row, 8.0, palette.bg_row_hover);
        }

        let cols = state.row_columns(row);
        let elevated = is_elevated_entry(entry);

        let port_color = if elevated {
            palette.warning_text
        } else {
            match entry.category {
                ProcessCategory::System => palette.text_secondary,
                _ => palette.accent_text,
            }
        };
        let port_text = format!(":{}", entry.port);
        self.draw_text(
            rt,
            brush,
            &port_text,
            cols.port,
            FontKind::Mono,
            FontWeightKind::Bold,
            13.0,
            TextAlign::Left,
            false,
            true,
            true,
            port_color,
        );

        let title = display_row_title(entry);
        self.draw_text(
            rt,
            brush,
            &title,
            cols.name,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            13.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );

        if let Some((badge_text, is_warn)) = row_badge(entry) {
            let text_w = self.measure_single_line_width(
                badge_text,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                10.5,
                false,
            );
            let pill_w = (text_w.ceil() + 16.0).clamp(44.0, cols.badge.width());
            let pill_rect = RectF::new(
                cols.badge.right - pill_w,
                cols.badge.top + 1.0,
                cols.badge.right,
                cols.badge.bottom - 1.0,
            );
            fill_rounded_rect(
                rt,
                brush,
                pill_rect,
                4.0,
                if is_warn {
                    palette.warning_bg
                } else {
                    palette.bg_badge_neutral
                },
            );
            self.draw_text(
                rt,
                brush,
                badge_text,
                pill_rect,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                10.5,
                TextAlign::Center,
                false,
                true,
                false,
                if is_warn {
                    palette.warning_text
                } else {
                    palette.text_secondary
                },
            );
        }

        let addr_label = display_bind_label(entry);
        self.draw_text(
            rt,
            brush,
            &addr_label,
            cols.detail_addr,
            FontKind::Ui,
            FontWeightKind::Regular,
            11.0,
            TextAlign::Left,
            false,
            true,
            true,
            palette.text_secondary,
        );

        let pid_label = format!("PID {}", entry.process.pid);
        self.draw_text(
            rt,
            brush,
            &pid_label,
            cols.detail_pid,
            FontKind::Ui,
            FontWeightKind::Regular,
            11.0,
            TextAlign::Left,
            false,
            true,
            true,
            palette.text_secondary,
        );

        if elevated {
            self.draw_text(
                rt,
                brush,
                "Admin",
                cols.detail_user,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.0,
                TextAlign::Left,
                false,
                true,
                false,
                palette.warning_text,
            );
        } else if let Some(ref parent) = entry.parent_label {
            if parent != "Orphaned" {
                self.draw_text(
                    rt,
                    brush,
                    parent,
                    cols.detail_user,
                    FontKind::Ui,
                    FontWeightKind::Regular,
                    11.0,
                    TextAlign::Left,
                    false,
                    true,
                    false,
                    palette.text_muted,
                );
            }
        } else if let Some(mem) = entry.memory_mb {
            let mem_text = format!("{:.0} MB", mem);
            self.draw_text(
                rt,
                brush,
                &mem_text,
                cols.detail_user,
                FontKind::Ui,
                FontWeightKind::Regular,
                11.0,
                TextAlign::Left,
                false,
                true,
                true,
                palette.text_muted,
            );
        }

        if state.is_pending_kill(entry) {
            let hovered = state.hovered == HitTarget::RowKill(idx);
            fill_rounded_rect(
                rt,
                brush,
                cols.confirm,
                6.0,
                if hovered {
                    palette.danger
                } else {
                    palette.danger_bg
                },
            );
            stroke_rounded_rect(rt, brush, cols.confirm, 6.0, palette.danger, 1.0);
            self.draw_text(
                rt,
                brush,
                "Confirm?",
                cols.confirm,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Center,
                false,
                true,
                false,
                if hovered {
                    D2D1_COLOR_F {
                        r: 1.0,
                        g: 1.0,
                        b: 1.0,
                        a: 1.0,
                    }
                } else {
                    palette.danger_text
                },
            );
        } else {
            if entry.can_open_in_browser() {
                let hov = state.hovered == HitTarget::RowOpen(idx);
                if hov {
                    fill_rounded_rect(rt, brush, cols.slot_open, 6.0, palette.bg_button_hover);
                }
                draw_open_icon(
                    rt,
                    brush,
                    (cols.slot_open.left + cols.slot_open.right) * 0.5,
                    (cols.slot_open.top + cols.slot_open.bottom) * 0.5,
                    if hov {
                        palette.accent_text
                    } else {
                        palette.text_secondary
                    },
                );
            }

            let copy_hov = state.hovered == HitTarget::RowCopy(idx);
            if copy_hov {
                fill_rounded_rect(rt, brush, cols.slot_copy, 6.0, palette.bg_button_hover);
            }
            draw_copy_icon(
                rt,
                brush,
                (cols.slot_copy.left + cols.slot_copy.right) * 0.5,
                (cols.slot_copy.top + cols.slot_copy.bottom) * 0.5,
                if copy_hov {
                    palette.text_primary
                } else {
                    palette.text_secondary
                },
            );

            if entry.folder_path().is_some() {
                let hov = state.hovered == HitTarget::RowFolder(idx);
                if hov {
                    fill_rounded_rect(rt, brush, cols.slot_folder, 6.0, palette.bg_button_hover);
                }
                draw_folder_icon(
                    rt,
                    brush,
                    (cols.slot_folder.left + cols.slot_folder.right) * 0.5,
                    (cols.slot_folder.top + cols.slot_folder.bottom) * 0.5,
                    if hov {
                        palette.text_primary
                    } else {
                        palette.text_secondary
                    },
                );
            }

            let cx = (cols.slot_end.left + cols.slot_end.right) * 0.5;
            let cy = (cols.slot_end.top + cols.slot_end.bottom) * 0.5;
            match entry.kill_policy {
                KillPolicy::Allowed => {
                    let hov = state.hovered == HitTarget::RowKill(idx);
                    if hov {
                        fill_rounded_rect(rt, brush, cols.slot_end, 6.0, palette.danger_bg);
                    }
                    draw_close_icon(
                        rt,
                        brush,
                        cx,
                        cy,
                        4.4,
                        if hov {
                            palette.danger
                        } else {
                            palette.text_secondary
                        },
                    );
                }
                KillPolicy::RequiresElevation => {
                    let hov = state.hovered == HitTarget::RowElevate(idx);
                    if hov {
                        fill_rounded_rect(rt, brush, cols.slot_end, 6.0, palette.warning_bg);
                    }
                    draw_shield_icon(rt, brush, cx, cy, palette.warning_text);
                }
                KillPolicy::BridgeProtected { .. } | KillPolicy::SystemProtected => {
                    let hov = state.hovered == HitTarget::RowProtected(idx);
                    if hov {
                        fill_rounded_rect(rt, brush, cols.slot_end, 6.0, palette.bg_button_hover);
                    }
                    draw_lock_icon(
                        rt,
                        brush,
                        cx,
                        cy,
                        if hov {
                            palette.text_secondary
                        } else {
                            palette.text_muted
                        },
                    );
                }
            }
        }
    }

    fn draw_inspector(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let Some(entry) = state.inspected_entry().cloned() else {
            return;
        };
        let t = state.top_offset();

        let header_title = format!(
            ":{}  {}",
            entry.port,
            display_process_name(&entry.process_name)
        );
        self.draw_text(
            rt,
            brush,
            &header_title,
            RectF::new(16.0, t + 12.0, 296.0, t + 40.0),
            FontKind::Ui,
            FontWeightKind::SemiBold,
            15.0,
            TextAlign::Left,
            false,
            true,
            true,
            palette.text_primary,
        );

        let is_pinned = state.settings.is_port_pinned(entry.port);
        let pin_r = state.inspector_pin_rect();
        fill_rounded_rect(
            rt,
            brush,
            pin_r,
            6.0,
            if is_pinned {
                palette.accent_soft
            } else if state.hovered == HitTarget::InspectorPinPort {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            if is_pinned { "Pinned" } else { "Pin Port" },
            pin_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            if is_pinned {
                palette.accent_text
            } else {
                palette.text_primary
            },
        );

        let close_r = state.inspector_close_rect();
        fill_rounded_rect(
            rt,
            brush,
            close_r,
            6.0,
            if state.hovered == HitTarget::InspectorClose {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            "Back",
            close_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );

        draw_line(
            rt,
            brush,
            0.0,
            t + 55.5,
            POPOVER_WIDTH,
            t + 55.5,
            palette.border_subtle,
            1.0,
        );

        let ram_val = entry
            .memory_mb
            .map(|m| format!("{:.1} MB", m))
            .unwrap_or_else(|| "N/A".to_string());
        let cpu_val = entry
            .cpu_percent
            .map(|c| format!("{:.1}%", c))
            .unwrap_or_else(|| "0.0%".to_string());
        let up_val = entry
            .uptime_secs
            .map(format_uptime)
            .unwrap_or_else(|| "N/A".to_string());

        let tiles = [
            (
                "Memory",
                ram_val,
                RectF::new(16.0, t + 68.0, 160.0, t + 120.0),
            ),
            (
                "CPU",
                cpu_val,
                RectF::new(168.0, t + 68.0, 312.0, t + 120.0),
            ),
            (
                "Uptime",
                up_val,
                RectF::new(320.0, t + 68.0, 464.0, t + 120.0),
            ),
        ];
        for (label, val, r) in tiles {
            fill_rounded_rect(rt, brush, r, 8.0, palette.bg_input);
            stroke_rounded_rect(rt, brush, r, 8.0, palette.border_subtle, 1.0);
            self.draw_text(
                rt,
                brush,
                label,
                RectF::new(r.left + 12.0, r.top + 8.0, r.right - 12.0, r.top + 24.0),
                FontKind::Ui,
                FontWeightKind::Regular,
                11.0,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_muted,
            );
            self.draw_text(
                rt,
                brush,
                &val,
                RectF::new(r.left + 12.0, r.top + 26.0, r.right - 12.0, r.bottom - 8.0),
                FontKind::Mono,
                FontWeightKind::SemiBold,
                13.5,
                TextAlign::Left,
                false,
                true,
                true,
                palette.text_primary,
            );
        }

        let mut fields: Vec<(&str, String)> = vec![
            ("Process", entry.process_name.clone()),
            (
                "Bind",
                format!("{}  PID {}", display_bind_label(&entry), entry.process.pid),
            ),
        ];
        if let Some(ref fw) = entry.framework {
            fields.push(("Framework", fw.clone()));
        }
        if let Some(ref proj) = entry.project_label {
            fields.push(("Project", proj.clone()));
        }
        if let Some(ref parent) = entry.parent_label {
            fields.push(("Parent", parent.clone()));
        }
        if let Some(ref cwd) = entry.cwd {
            fields.push(("CWD", cwd.to_string_lossy().into_owned()));
        } else if let Some(ref exe) = entry.exe_path {
            fields.push(("Binary", exe.to_string_lossy().into_owned()));
        }
        if let Some(ref cmd) = entry.command_line {
            fields.push(("Command", cmd.clone()));
        }
        if let Some(ref wsl) = entry.wsl_info {
            let mut txt = format!("{}  PID {}", wsl.process_name, wsl.linux_pid);
            if let Some(ref wcwd) = wsl.cwd {
                txt.push_str(&format!("  {}", wcwd));
            }
            fields.push(("WSL2", txt));
        }

        let mut y = t + 136.0;
        let max_y = state.window_h - 144.0;
        for (label, value) in fields {
            if y + 24.0 > max_y {
                break;
            }
            self.draw_text(
                rt,
                brush,
                label,
                RectF::new(16.0, y, 100.0, y + 24.0),
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_muted,
            );
            self.draw_text(
                rt,
                brush,
                &value,
                RectF::new(104.0, y, 464.0, y + 24.0),
                FontKind::Mono,
                FontWeightKind::Regular,
                11.5,
                TextAlign::Left,
                false,
                true,
                true,
                if label == "Parent" && entry.is_orphan {
                    palette.warning_text
                } else {
                    palette.text_primary
                },
            );
            y += 28.0;
        }

        let peek_top = state.window_h - 124.0;
        let peek_box = RectF::new(16.0, peek_top, 464.0, peek_top + 44.0);
        fill_rounded_rect(rt, brush, peek_box, 6.0, palette.bg_input);
        stroke_rounded_rect(rt, brush, peek_box, 6.0, palette.border_subtle, 1.0);
        let (peek_text, peek_color) = match &state.peek_state {
            PeekState::Loading(p) if *p == entry.port => (
                "Probing http://localhost...".to_string(),
                palette.accent_text,
            ),
            PeekState::Ready(p, res) if *p == entry.port => {
                (format!("HTTP {}", res.summary()), palette.accent_text)
            }
            PeekState::Error(p, err) if *p == entry.port => {
                (format!("Peek failed: {}", err), palette.danger_text)
            }
            _ => {
                if entry.can_open_in_browser() {
                    (
                        "Click HTTP Peek for a 150 ms loopback GET / probe".to_string(),
                        palette.text_muted,
                    )
                } else {
                    (
                        "HTTP Peek is only enabled for HTTP ports".to_string(),
                        palette.text_muted,
                    )
                }
            }
        };
        self.draw_text(
            rt,
            brush,
            &peek_text,
            RectF::new(
                peek_box.left + 12.0,
                peek_box.top,
                peek_box.right - 12.0,
                peek_box.bottom,
            ),
            FontKind::Mono,
            FontWeightKind::Regular,
            11.5,
            TextAlign::Left,
            false,
            true,
            true,
            peek_color,
        );

        if entry.can_open_in_browser() {
            let r = state.inspector_peek_btn_rect();
            fill_rounded_rect(
                rt,
                brush,
                r,
                6.0,
                if state.hovered == HitTarget::InspectorPeek {
                    palette.accent
                } else {
                    palette.accent_soft
                },
            );
            self.draw_text(
                rt,
                brush,
                "HTTP Peek",
                r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Center,
                false,
                true,
                false,
                if state.hovered == HitTarget::InspectorPeek {
                    D2D1_COLOR_F {
                        r: 1.0,
                        g: 1.0,
                        b: 1.0,
                        a: 1.0,
                    }
                } else {
                    palette.accent_text
                },
            );
        }

        if entry.folder_path().is_some() {
            let r = state.inspector_folder_btn_rect();
            fill_rounded_rect(
                rt,
                brush,
                r,
                6.0,
                if state.hovered == HitTarget::InspectorOpenFolder {
                    palette.bg_button_hover
                } else {
                    palette.bg_button
                },
            );
            self.draw_text(
                rt,
                brush,
                "Open Folder",
                r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Center,
                false,
                true,
                false,
                palette.text_primary,
            );
        }

        if entry.command_line.is_some() {
            let r = state.inspector_copy_cmd_btn_rect();
            fill_rounded_rect(
                rt,
                brush,
                r,
                6.0,
                if state.hovered == HitTarget::InspectorCopyCmd {
                    palette.bg_button_hover
                } else {
                    palette.bg_button
                },
            );
            self.draw_text(
                rt,
                brush,
                "Copy Cmd",
                r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Center,
                false,
                true,
                false,
                palette.text_primary,
            );
        }

        let extra_r = state.inspector_extra_action_rect();
        if matches!(
            entry.category,
            ProcessCategory::BridgeWsl | ProcessCategory::BridgeDocker
        ) {
            let label = if entry.category == ProcessCategory::BridgeWsl {
                "Stop WSL"
            } else {
                "Stop Docker"
            };
            let hov = state.hovered == HitTarget::InspectorBridgeStop;
            fill_rounded_rect(
                rt,
                brush,
                extra_r,
                6.0,
                if hov {
                    palette.danger
                } else {
                    palette.warning_bg
                },
            );
            self.draw_text(
                rt,
                brush,
                label,
                extra_r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Center,
                false,
                true,
                false,
                if hov {
                    D2D1_COLOR_F {
                        r: 1.0,
                        g: 1.0,
                        b: 1.0,
                        a: 1.0,
                    }
                } else {
                    palette.warning_text
                },
            );
        } else if entry.command_line.is_some() {
            let hov = state.hovered == HitTarget::InspectorManageService;
            fill_rounded_rect(
                rt,
                brush,
                extra_r,
                6.0,
                if hov {
                    palette.accent
                } else {
                    palette.bg_button
                },
            );
            self.draw_text(
                rt,
                brush,
                "Manage",
                extra_r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Center,
                false,
                true,
                false,
                if hov {
                    D2D1_COLOR_F {
                        r: 1.0,
                        g: 1.0,
                        b: 1.0,
                        a: 1.0,
                    }
                } else {
                    palette.accent_text
                },
            );
        }
    }

    fn draw_history(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let t = state.top_offset();
        self.draw_text(
            rt,
            brush,
            "Recent Stopped Servers",
            RectF::new(16.0, t + 12.0, 320.0, t + 40.0),
            FontKind::Ui,
            FontWeightKind::SemiBold,
            15.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );

        let close_r = state.history_close_rect();
        fill_rounded_rect(
            rt,
            brush,
            close_r,
            6.0,
            if state.hovered == HitTarget::HistoryClose {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            "Done",
            close_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );

        draw_line(
            rt,
            brush,
            0.0,
            t + 55.5,
            POPOVER_WIDTH,
            t + 55.5,
            palette.border_subtle,
            1.0,
        );

        let items = state.relaunch_history.items();
        if items.is_empty() {
            self.draw_text(
                rt,
                brush,
                "No recently stopped dev servers",
                RectF::new(28.0, t + 200.0, POPOVER_WIDTH - 28.0, t + 224.0),
                FontKind::Ui,
                FontWeightKind::SemiBold,
                14.0,
                TextAlign::Center,
                false,
                true,
                false,
                palette.text_primary,
            );
            self.draw_text(
                rt,
                brush,
                "Dev servers stopped manually from the port list are saved here for one-click relaunch. Managed services and portling.toml stacks stay in the Services and Workspace tabs.",
                RectF::new(36.0, t + 228.0, POPOVER_WIDTH - 36.0, t + 308.0),
                FontKind::Ui,
                FontWeightKind::Regular,
                12.0,
                TextAlign::Center,
                true,
                false,
                false,
                palette.text_secondary,
            );
            return;
        }

        for (idx, rec) in items.iter().take(6).enumerate() {
            let row = state.history_row_rect(idx);
            fill_rounded_rect(rt, brush, row, 8.0, palette.bg_input);
            stroke_rounded_rect(rt, brush, row, 8.0, palette.border_subtle, 1.0);

            let port_txt = format!(":{}", rec.port);
            self.draw_text(
                rt,
                brush,
                &port_txt,
                RectF::new(
                    row.left + 12.0,
                    row.top + 8.0,
                    row.left + 68.0,
                    row.top + 28.0,
                ),
                FontKind::Mono,
                FontWeightKind::Bold,
                13.0,
                TextAlign::Left,
                false,
                true,
                true,
                palette.accent_text,
            );

            let title = rec
                .project_label
                .as_deref()
                .unwrap_or_else(|| display_process_name(&rec.process_name));
            self.draw_text(
                rt,
                brush,
                title,
                RectF::new(
                    row.left + 72.0,
                    row.top + 8.0,
                    row.right - 124.0,
                    row.top + 28.0,
                ),
                FontKind::Ui,
                FontWeightKind::SemiBold,
                13.0,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_primary,
            );

            self.draw_text(
                rt,
                brush,
                &rec.command_line,
                RectF::new(
                    row.left + 12.0,
                    row.top + 32.0,
                    row.right - 124.0,
                    row.top + 52.0,
                ),
                FontKind::Mono,
                FontWeightKind::Regular,
                10.5,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_secondary,
            );

            let rel_r = state.history_relaunch_rect(row);
            let rel_hov = state.hovered == HitTarget::HistoryRelaunch(idx);
            fill_rounded_rect(
                rt,
                brush,
                rel_r,
                6.0,
                if rel_hov {
                    palette.accent
                } else {
                    palette.accent_soft
                },
            );
            self.draw_text(
                rt,
                brush,
                "Relaunch",
                rel_r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Center,
                false,
                true,
                false,
                if rel_hov {
                    D2D1_COLOR_F {
                        r: 1.0,
                        g: 1.0,
                        b: 1.0,
                        a: 1.0,
                    }
                } else {
                    palette.accent_text
                },
            );

            let rm_r = state.history_remove_rect(row);
            let rm_hov = state.hovered == HitTarget::HistoryRemove(idx);
            if rm_hov {
                fill_rounded_rect(rt, brush, rm_r, 6.0, palette.danger_bg);
            }
            draw_close_icon(
                rt,
                brush,
                (rm_r.left + rm_r.right) * 0.5,
                (rm_r.top + rm_r.bottom) * 0.5,
                4.0,
                if rm_hov {
                    palette.danger
                } else {
                    palette.text_muted
                },
            );
        }
    }

    fn draw_winnat_card(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        diag: &WinNatDiagnostic,
        palette: &ThemePalette,
    ) {
        let ltop = state.list_top();
        let card = RectF::new(16.0, ltop + 16.0, POPOVER_WIDTH - 16.0, ltop + 228.0);
        fill_rounded_rect(rt, brush, card, 8.0, palette.danger_bg);
        stroke_rounded_rect(rt, brush, card, 8.0, palette.danger, 1.0);

        draw_warning_icon(rt, brush, 36.0, card.top + 24.0, palette.danger_text);

        let title = format!("Port {} is reserved by WinNAT", diag.queried_port);
        self.draw_text(
            rt,
            brush,
            &title,
            RectF::new(52.0, card.top + 12.0, card.right - 16.0, card.top + 36.0),
            FontKind::Ui,
            FontWeightKind::SemiBold,
            13.5,
            TextAlign::Left,
            false,
            true,
            true,
            palette.danger_text,
        );

        let detail = format!(
            "Windows Hyper-V / WinNAT excluded TCP range {} to {}. Binding to this port will fail even though no process is listening.",
            diag.blocking_range.start_port, diag.blocking_range.end_port
        );
        self.draw_text(
            rt,
            brush,
            &detail,
            RectF::new(28.0, card.top + 44.0, card.right - 16.0, card.top + 96.0),
            FontKind::Ui,
            FontWeightKind::Regular,
            12.0,
            TextAlign::Left,
            true,
            false,
            false,
            palette.text_primary,
        );

        if let Some(suggested) = diag.suggested_free_port {
            let suggestion = format!("Nearest free port: :{}", suggested);
            self.draw_text(
                rt,
                brush,
                &suggestion,
                RectF::new(28.0, card.top + 100.0, card.right - 16.0, card.top + 120.0),
                FontKind::Mono,
                FontWeightKind::SemiBold,
                12.0,
                TextAlign::Left,
                false,
                true,
                true,
                palette.accent_text,
            );
        }

        let cmd_box = RectF::new(28.0, card.top + 128.0, card.right - 16.0, card.top + 156.0);
        fill_rounded_rect(rt, brush, cmd_box, 6.0, palette.bg_input);
        stroke_rounded_rect(rt, brush, cmd_box, 6.0, palette.border_subtle, 1.0);
        self.draw_text(
            rt,
            brush,
            diag.reset_command,
            RectF::new(
                cmd_box.left + 12.0,
                cmd_box.top,
                cmd_box.right - 12.0,
                cmd_box.bottom,
            ),
            FontKind::Mono,
            FontWeightKind::Regular,
            11.5,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );

        let copy_btn = state.winnat_copy_rect();
        let copy_hov = state.hovered == HitTarget::WinNatCopyReset;
        fill_rounded_rect(
            rt,
            brush,
            copy_btn,
            6.0,
            if copy_hov {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        stroke_rounded_rect(rt, brush, copy_btn, 6.0, palette.border_strong, 1.0);
        self.draw_text(
            rt,
            brush,
            "Copy Reset Command",
            copy_btn,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );

        if let Some(suggested) = diag.suggested_free_port {
            let sug_btn = state.winnat_suggested_rect();
            let sug_hov = state.hovered == HitTarget::WinNatUseSuggested(suggested);
            fill_rounded_rect(
                rt,
                brush,
                sug_btn,
                6.0,
                if sug_hov {
                    palette.accent
                } else {
                    palette.accent_soft
                },
            );
            let sug_label = format!("Copy Port :{}", suggested);
            self.draw_text(
                rt,
                brush,
                &sug_label,
                sug_btn,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                12.0,
                TextAlign::Center,
                false,
                true,
                true,
                if sug_hov {
                    D2D1_COLOR_F {
                        r: 1.0,
                        g: 1.0,
                        b: 1.0,
                        a: 1.0,
                    }
                } else {
                    palette.accent_text
                },
            );
        }
    }

    fn draw_empty_state(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let ltop = state.list_top();
        let (title, subtitle) = if let Some(port) = state.parsed_queried_port() {
            (
                format!("Port {} is available", port),
                "No listening process or WinNAT reservation found.".to_string(),
            )
        } else if !state.search_query.is_empty() {
            (
                "No matching ports".to_string(),
                "Press Esc to clear filter or switch to All.".to_string(),
            )
        } else if state.last_scan_at.is_none() {
            (
                "Scanning local ports...".to_string(),
                "Reading IPv4 and IPv6 TCP listeners.".to_string(),
            )
        } else {
            (
                "No active dev ports".to_string(),
                "Start a local server or switch to All to inspect system sockets.".to_string(),
            )
        };

        self.draw_text(
            rt,
            brush,
            &title,
            RectF::new(32.0, ltop + 144.0, POPOVER_WIDTH - 32.0, ltop + 168.0),
            FontKind::Ui,
            FontWeightKind::SemiBold,
            14.0,
            TextAlign::Center,
            false,
            true,
            true,
            palette.text_primary,
        );
        self.draw_text(
            rt,
            brush,
            &subtitle,
            RectF::new(40.0, ltop + 172.0, POPOVER_WIDTH - 40.0, ltop + 216.0),
            FontKind::Ui,
            FontWeightKind::Regular,
            12.0,
            TextAlign::Center,
            true,
            false,
            false,
            palette.text_secondary,
        );
    }

    fn draw_footer(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let lbot = state.list_bottom();
        draw_line(
            rt,
            brush,
            0.0,
            lbot - 0.5,
            POPOVER_WIDTH,
            lbot - 0.5,
            palette.border_subtle,
            1.0,
        );

        let status_top = lbot + 4.0;
        let status_bottom = state.window_h - 4.0;
        let status_left = 16.0;
        let status_max_right = state.footer_expand_rect().left - 12.0;

        if let Some((msg, is_err)) = state.active_toast() {
            self.draw_text(
                rt,
                brush,
                msg,
                RectF::new(status_left, status_top, status_max_right, status_bottom),
                FontKind::Ui,
                FontWeightKind::SemiBold,
                11.5,
                TextAlign::Left,
                false,
                true,
                false,
                if is_err {
                    palette.danger_text
                } else {
                    palette.accent_text
                },
            );
        } else {
            let count = state.live_visible_count();
            let count_text = match (count, state.show_all) {
                (1, false) => "1 dev port".to_string(),
                (1, true) => "1 port".to_string(),
                (n, false) => format!("{} dev ports", n),
                (n, true) => format!("{} ports", n),
            };
            let count_w = self
                .measure_single_line_width(
                    &count_text,
                    FontKind::Ui,
                    FontWeightKind::Regular,
                    11.5,
                    true,
                )
                .ceil();
            let count_right = (status_left + count_w + 2.0).min(status_max_right);
            self.draw_text(
                rt,
                brush,
                &count_text,
                RectF::new(status_left, status_top, count_right, status_bottom),
                FontKind::Ui,
                FontWeightKind::Regular,
                11.5,
                TextAlign::Left,
                false,
                true,
                true,
                palette.text_secondary,
            );

            let mut cursor_x = status_left + count_w + 12.0;
            if state.last_scan_at.is_some() && cursor_x + 24.0 < status_max_right {
                let dur_text = format!("{} ms", state.last_scan_ms);
                let dur_w = self
                    .measure_single_line_width(
                        &dur_text,
                        FontKind::Ui,
                        FontWeightKind::Regular,
                        11.5,
                        true,
                    )
                    .ceil();
                self.draw_text(
                    rt,
                    brush,
                    &dur_text,
                    RectF::new(
                        cursor_x,
                        status_top,
                        (cursor_x + dur_w + 2.0).min(status_max_right),
                        status_bottom,
                    ),
                    FontKind::Ui,
                    FontWeightKind::Regular,
                    11.5,
                    TextAlign::Left,
                    false,
                    true,
                    true,
                    palette.text_muted,
                );
                cursor_x += dur_w + 12.0;
            }

            if state.is_elevated && cursor_x + 36.0 < status_max_right {
                self.draw_text(
                    rt,
                    brush,
                    "Admin",
                    RectF::new(cursor_x, status_top, status_max_right, status_bottom),
                    FontKind::Ui,
                    FontWeightKind::SemiBold,
                    11.5,
                    TextAlign::Left,
                    false,
                    true,
                    false,
                    palette.accent_text,
                );
            }
        }

        // Footer icon buttons (28x28 DIP): Expand, History, Pin, Refresh, Settings
        let exp_r = state.footer_expand_rect();
        if state.expanded {
            fill_rounded_rect(rt, brush, exp_r, 6.0, palette.accent_soft);
        } else if state.hovered == HitTarget::FooterExpand {
            fill_rounded_rect(rt, brush, exp_r, 6.0, palette.bg_button_hover);
        }
        draw_expand_icon(
            rt,
            brush,
            (exp_r.left + exp_r.right) * 0.5,
            (exp_r.top + exp_r.bottom) * 0.5,
            if state.expanded {
                palette.accent_text
            } else if state.hovered == HitTarget::FooterExpand {
                palette.text_primary
            } else {
                palette.text_secondary
            },
        );

        let hist_r = state.footer_history_rect();
        if state.hovered == HitTarget::FooterHistory {
            fill_rounded_rect(rt, brush, hist_r, 6.0, palette.bg_button_hover);
        }
        draw_history_icon(
            rt,
            brush,
            (hist_r.left + hist_r.right) * 0.5,
            (hist_r.top + hist_r.bottom) * 0.5,
            if !state.relaunch_history.items().is_empty() {
                palette.accent_text
            } else if state.hovered == HitTarget::FooterHistory {
                palette.text_primary
            } else {
                palette.text_secondary
            },
        );

        let pin_r = state.footer_pin_rect();
        if state.settings.pinned {
            fill_rounded_rect(rt, brush, pin_r, 6.0, palette.accent_soft);
        } else if state.hovered == HitTarget::FooterPin {
            fill_rounded_rect(rt, brush, pin_r, 6.0, palette.bg_button_hover);
        }
        draw_pin_icon(
            rt,
            brush,
            (pin_r.left + pin_r.right) * 0.5,
            (pin_r.top + pin_r.bottom) * 0.5,
            if state.settings.pinned {
                palette.accent_text
            } else {
                palette.text_secondary
            },
        );

        let ref_r = state.footer_refresh_rect();
        if state.hovered == HitTarget::FooterRefresh {
            fill_rounded_rect(rt, brush, ref_r, 6.0, palette.bg_button_hover);
        }
        draw_refresh_icon(
            rt,
            brush,
            (ref_r.left + ref_r.right) * 0.5,
            (ref_r.top + ref_r.bottom) * 0.5,
            if state.hovered == HitTarget::FooterRefresh {
                palette.text_primary
            } else {
                palette.text_secondary
            },
        );

        let set_r = state.footer_settings_rect();
        if state.hovered == HitTarget::FooterSettings {
            fill_rounded_rect(rt, brush, set_r, 6.0, palette.bg_button_hover);
        }
        draw_settings_icon(
            rt,
            brush,
            (set_r.left + set_r.right) * 0.5,
            (set_r.top + set_r.bottom) * 0.5,
            if state.hovered == HitTarget::FooterSettings {
                palette.text_primary
            } else {
                palette.text_secondary
            },
        );
    }

    fn draw_tooltip(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let Some((anchor, text)) = state.active_tooltip() else {
            return;
        };

        let text_w = self
            .measure_single_line_width(&text, FontKind::Ui, FontWeightKind::Regular, 11.5, false)
            .ceil();
        let tip_w = (text_w + 16.0).min(state.window_w - 16.0);
        let tip_h = 24.0;

        let center_x = (anchor.left + anchor.right) * 0.5;
        let mut left = (center_x - tip_w * 0.5).round();
        left = left.clamp(8.0, state.window_w - 8.0 - tip_w);

        let top = if anchor.top - tip_h - 6.0 >= 8.0 {
            (anchor.top - tip_h - 6.0).round()
        } else {
            (anchor.bottom + 6.0)
                .min(state.window_h - tip_h - 8.0)
                .round()
        };

        let tip_rect = RectF::new(left, top, left + tip_w, top + tip_h);
        fill_rounded_rect(rt, brush, tip_rect, 6.0, palette.bg_settings);
        stroke_rounded_rect(rt, brush, tip_rect, 6.0, palette.border_strong, 1.0);
        self.draw_text(
            rt,
            brush,
            &text,
            RectF::new(
                tip_rect.left + 8.0,
                tip_rect.top,
                tip_rect.right - 8.0,
                tip_rect.bottom,
            ),
            FontKind::Ui,
            FontWeightKind::Regular,
            11.5,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );
    }

    fn draw_settings(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        state: &AppState,
        palette: &ThemePalette,
    ) {
        let t = state.top_offset();
        self.draw_text(
            rt,
            brush,
            "Settings",
            RectF::new(16.0, t + 12.0, 260.0, t + 40.0),
            FontKind::Ui,
            FontWeightKind::SemiBold,
            15.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );

        let close_r = state.settings_close_rect();
        fill_rounded_rect(
            rt,
            brush,
            close_r,
            6.0,
            if state.hovered == HitTarget::SettingsClose {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            "Done",
            close_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );

        draw_line(
            rt,
            brush,
            0.0,
            t + 55.5,
            POPOVER_WIDTH,
            t + 55.5,
            palette.border_subtle,
            1.0,
        );

        self.draw_text(
            rt,
            brush,
            "Global Hotkey",
            RectF::new(16.0, t + 72.0, 280.0, t + 96.0),
            FontKind::Ui,
            FontWeightKind::SemiBold,
            13.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );
        draw_toggle_switch(
            rt,
            brush,
            state.settings_hotkey_toggle_rect(),
            state.settings.hotkey_enabled,
            palette,
        );

        let rec_r = state.settings_hotkey_record_rect();
        fill_rounded_rect(rt, brush, rec_r, 6.0, palette.bg_input);
        let rec_border = if state.recording_hotkey {
            palette.accent
        } else if state.hotkey_error.is_some() {
            palette.danger
        } else if state.hovered == HitTarget::SettingsHotkeyRecord {
            palette.border_strong
        } else {
            palette.border_subtle
        };
        stroke_rounded_rect(
            rt,
            brush,
            rec_r,
            6.0,
            rec_border,
            if state.recording_hotkey { 1.5 } else { 1.0 },
        );
        let rec_label = if state.recording_hotkey {
            "Press modifier + key (Esc to cancel)".to_string()
        } else {
            format!("Shortcut: {}", state.settings.hotkey_label())
        };
        self.draw_text(
            rt,
            brush,
            &rec_label,
            RectF::new(
                rec_r.left + 12.0,
                rec_r.top,
                rec_r.right - 12.0,
                rec_r.bottom,
            ),
            FontKind::Mono,
            FontWeightKind::Regular,
            11.5,
            TextAlign::Left,
            false,
            true,
            false,
            if state.recording_hotkey {
                palette.accent_text
            } else {
                palette.text_primary
            },
        );

        let rst_r = state.settings_hotkey_reset_rect();
        fill_rounded_rect(
            rt,
            brush,
            rst_r,
            6.0,
            if state.hovered == HitTarget::SettingsHotkeyReset {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            "Reset",
            rst_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );

        if let Some(ref err) = state.hotkey_error {
            self.draw_text(
                rt,
                brush,
                err,
                RectF::new(16.0, t + 140.0, POPOVER_WIDTH - 16.0, t + 156.0),
                FontKind::Ui,
                FontWeightKind::Regular,
                11.0,
                TextAlign::Left,
                false,
                true,
                false,
                palette.danger_text,
            );
        }

        draw_line(
            rt,
            brush,
            16.0,
            t + 160.5,
            POPOVER_WIDTH - 16.0,
            t + 160.5,
            palette.border_subtle,
            1.0,
        );

        self.draw_text(
            rt,
            brush,
            "Start with Windows",
            RectF::new(16.0, t + 172.0, 280.0, t + 196.0),
            FontKind::Ui,
            FontWeightKind::Regular,
            13.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );
        draw_toggle_switch(
            rt,
            brush,
            state.settings_autostart_rect(),
            state.autostart,
            palette,
        );

        self.draw_text(
            rt,
            brush,
            "Appearance",
            RectF::new(16.0, t + 216.0, 240.0, t + 244.0),
            FontKind::Ui,
            FontWeightKind::Regular,
            13.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );
        let theme_r = state.settings_theme_rect();
        fill_rounded_rect(
            rt,
            brush,
            theme_r,
            6.0,
            if state.hovered == HitTarget::SettingsThemeCycle {
                palette.bg_button_hover
            } else {
                palette.bg_button
            },
        );
        self.draw_text(
            rt,
            brush,
            state.settings.theme_mode.display_label(),
            theme_r,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            12.0,
            TextAlign::Center,
            false,
            true,
            false,
            palette.text_primary,
        );

        self.draw_text(
            rt,
            brush,
            "Default Filter",
            RectF::new(16.0, t + 260.0, 240.0, t + 292.0),
            FontKind::Ui,
            FontWeightKind::Regular,
            13.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );
        let seg_r = RectF::new(360.0, t + 260.0, 468.0, t + 292.0);
        fill_rounded_rect(rt, brush, seg_r, 6.0, palette.bg_input);
        stroke_rounded_rect(rt, brush, seg_r, 6.0, palette.border_subtle, 1.0);
        let d_dev = state.settings_default_dev_rect();
        let d_all = state.settings_default_all_rect();
        if !state.settings.default_show_all {
            fill_rounded_rect(rt, brush, d_dev, 4.0, palette.accent_soft);
        } else {
            fill_rounded_rect(rt, brush, d_all, 4.0, palette.accent_soft);
        }
        self.draw_text(
            rt,
            brush,
            "Dev",
            d_dev,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            11.5,
            TextAlign::Center,
            false,
            true,
            false,
            if !state.settings.default_show_all {
                palette.accent_text
            } else {
                palette.text_secondary
            },
        );
        self.draw_text(
            rt,
            brush,
            "All",
            d_all,
            FontKind::Ui,
            FontWeightKind::SemiBold,
            11.5,
            TextAlign::Center,
            false,
            true,
            false,
            if state.settings.default_show_all {
                palette.accent_text
            } else {
                palette.text_secondary
            },
        );

        self.draw_text(
            rt,
            brush,
            "Privileges",
            RectF::new(16.0, t + 308.0, 240.0, t + 336.0),
            FontKind::Ui,
            FontWeightKind::Regular,
            13.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_primary,
        );
        let admin_r = state.settings_admin_rect();
        if state.is_elevated {
            fill_rounded_rect(rt, brush, admin_r, 6.0, palette.accent_soft);
            self.draw_text(
                rt,
                brush,
                "Running as Admin",
                admin_r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                12.0,
                TextAlign::Center,
                false,
                true,
                false,
                palette.accent_text,
            );
        } else {
            fill_rounded_rect(
                rt,
                brush,
                admin_r,
                6.0,
                if state.hovered == HitTarget::SettingsRestartAdmin {
                    palette.warning_bg
                } else {
                    palette.bg_button
                },
            );
            stroke_rounded_rect(rt, brush, admin_r, 6.0, palette.border_subtle, 1.0);
            self.draw_text(
                rt,
                brush,
                "Restart as Admin",
                admin_r,
                FontKind::Ui,
                FontWeightKind::SemiBold,
                12.0,
                TextAlign::Center,
                false,
                true,
                false,
                palette.warning_text,
            );
        }

        draw_line(
            rt,
            brush,
            16.0,
            t + 352.5,
            POPOVER_WIDTH - 16.0,
            t + 352.5,
            palette.border_subtle,
            1.0,
        );

        self.draw_text(
            rt,
            brush,
            "Keyboard Shortcuts",
            RectF::new(16.0, t + 360.0, 260.0, t + 380.0),
            FontKind::Ui,
            FontWeightKind::SemiBold,
            12.0,
            TextAlign::Left,
            false,
            true,
            false,
            palette.text_secondary,
        );

        let shortcuts = [
            ("Space", "Inspect details and HTTP peek"),
            ("Ctrl+E", "Expand window and live logs"),
            ("Ctrl+P", "Pin or unpin selected port"),
            ("Ctrl+H", "Recent stopped servers"),
            ("Delete", "Confirm and stop process"),
            ("Ctrl+R", "Force immediate rescan"),
        ];
        for (i, (key, desc)) in shortcuts.iter().enumerate() {
            let y = t + 384.0 + i as f32 * 16.0;
            self.draw_text(
                rt,
                brush,
                key,
                RectF::new(16.0, y, 112.0, y + 16.0),
                FontKind::Mono,
                FontWeightKind::SemiBold,
                10.5,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_primary,
            );
            self.draw_text(
                rt,
                brush,
                desc,
                RectF::new(116.0, y, POPOVER_WIDTH - 16.0, y + 16.0),
                FontKind::Ui,
                FontWeightKind::Regular,
                11.0,
                TextAlign::Left,
                false,
                true,
                false,
                palette.text_secondary,
            );
        }

        self.draw_text(
            rt,
            brush,
            concat!("Portling v", env!("CARGO_PKG_VERSION")),
            RectF::new(16.0, state.window_h - 28.0, 200.0, state.window_h - 8.0),
            FontKind::Mono,
            FontWeightKind::Regular,
            10.5,
            TextAlign::Left,
            false,
            true,
            true,
            palette.text_muted,
        );
        self.draw_text(
            rt,
            brush,
            "Local only",
            RectF::new(
                280.0,
                state.window_h - 28.0,
                POPOVER_WIDTH - 16.0,
                state.window_h - 8.0,
            ),
            FontKind::Ui,
            FontWeightKind::Regular,
            10.5,
            TextAlign::Right,
            false,
            true,
            false,
            palette.text_muted,
        );
    }

    fn measure_single_line_width(
        &mut self,
        text: &str,
        kind: FontKind,
        weight: FontWeightKind,
        size: f32,
        tabular: bool,
    ) -> f32 {
        let fmt = FormatKey {
            kind,
            weight,
            size_tenths: (size * 10.0).round() as u16,
            align: TextAlign::Left,
            wrap: false,
            vcenter: true,
            tabular,
        };
        if let Some(layout) = self.get_layout(text, fmt, 400.0, 24.0) {
            let mut metrics = DWRITE_TEXT_METRICS::default();
            if unsafe { layout.GetMetrics(&mut metrics) }.is_ok() {
                return metrics.widthIncludingTrailingWhitespace;
            }
        }
        text.len() as f32 * size * 0.55
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_text(
        &mut self,
        rt: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        text: &str,
        rect: RectF,
        kind: FontKind,
        weight: FontWeightKind,
        size: f32,
        align: TextAlign,
        wrap: bool,
        vcenter: bool,
        tabular: bool,
        color: D2D1_COLOR_F,
    ) {
        let width = rect.width().max(1.0);
        let height = rect.height().max(1.0);
        let fmt = FormatKey {
            kind,
            weight,
            size_tenths: (size * 10.0).round() as u16,
            align,
            wrap,
            vcenter,
            tabular,
        };
        if let Some(layout) = self.get_layout(text, fmt, width, height) {
            unsafe {
                brush.SetColor(&color);
                rt.DrawTextLayout(
                    D2D_POINT_2F {
                        x: rect.left,
                        y: rect.top,
                    },
                    &layout,
                    brush,
                    D2D1_DRAW_TEXT_OPTIONS_CLIP,
                );
            }
        }
    }

    fn get_format(
        &mut self,
        key: FormatKey,
    ) -> Option<(IDWriteTextFormat, Option<IDWriteInlineObject>)> {
        if let Some(cached) = self.formats.get(&key) {
            return Some(cached.clone());
        }

        let font_name: Vec<u16> = match key.kind {
            FontKind::Ui => "Segoe UI Variable Text\0".encode_utf16().collect(),
            FontKind::Mono => "Cascadia Mono\0".encode_utf16().collect(),
        };
        let locale: Vec<u16> = "en-US\0".encode_utf16().collect();
        let weight = match key.weight {
            FontWeightKind::Regular => DWRITE_FONT_WEIGHT_NORMAL,
            FontWeightKind::SemiBold => DWRITE_FONT_WEIGHT_SEMI_BOLD,
            FontWeightKind::Bold => DWRITE_FONT_WEIGHT_BOLD,
        };

        let format = unsafe {
            self.dwrite_factory
                .CreateTextFormat(
                    PCWSTR(font_name.as_ptr()),
                    None,
                    weight,
                    DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL,
                    key.size_tenths as f32 / 10.0,
                    PCWSTR(locale.as_ptr()),
                )
                .ok()?
        };

        unsafe {
            let _ = format.SetTextAlignment(match key.align {
                TextAlign::Left => DWRITE_TEXT_ALIGNMENT_LEADING,
                TextAlign::Center => DWRITE_TEXT_ALIGNMENT_CENTER,
                TextAlign::Right => DWRITE_TEXT_ALIGNMENT_TRAILING,
            });
            let _ = format.SetParagraphAlignment(if key.vcenter {
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER
            } else {
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR
            });
            let _ = format.SetWordWrapping(if key.wrap {
                DWRITE_WORD_WRAPPING_WRAP
            } else {
                DWRITE_WORD_WRAPPING_NO_WRAP
            });
        }

        let ellipsis = if !key.wrap {
            unsafe { self.dwrite_factory.CreateEllipsisTrimmingSign(&format).ok() }
        } else {
            None
        };

        self.formats.insert(key, (format.clone(), ellipsis.clone()));
        Some((format, ellipsis))
    }

    fn get_layout(
        &mut self,
        text: &str,
        fmt: FormatKey,
        width: f32,
        height: f32,
    ) -> Option<IDWriteTextLayout> {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        text.hash(&mut hasher);
        let key = LayoutKey {
            text_hash: hasher.finish(),
            text_len: text.len(),
            fmt,
            width_tenths: (width * 10.0).round() as u32,
            height_tenths: (height * 10.0).round() as u32,
        };

        if let Some(layout) = self.layouts.get(&key) {
            return Some(layout.clone());
        }

        if self.layouts.len() >= 512 {
            self.layouts.clear();
        }

        let (format, ellipsis) = self.get_format(fmt)?;
        let wide: Vec<u16> = text.encode_utf16().collect();
        let layout = unsafe {
            self.dwrite_factory
                .CreateTextLayout(&wide, &format, width, height)
                .ok()?
        };

        if fmt.tabular && !wide.is_empty() {
            unsafe {
                let _ = layout.SetTypography(
                    &self.tabular_typography,
                    DWRITE_TEXT_RANGE {
                        startPosition: 0,
                        length: wide.len() as u32,
                    },
                );
            }
        }

        if let Some(sign) = ellipsis {
            let trimming = DWRITE_TRIMMING {
                granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER,
                delimiter: 0,
                delimiterCount: 0,
            };
            unsafe {
                let _ = layout.SetTrimming(&trimming, &sign);
            }
        }

        self.layouts.insert(key, layout.clone());
        Some(layout)
    }
}

// ---- Direct2D Drawing Primitives & Uniform-Stroke Vector Icons ----

fn to_d2d_rect(r: RectF) -> D2D_RECT_F {
    D2D_RECT_F {
        left: r.left,
        top: r.top,
        right: r.right,
        bottom: r.bottom,
    }
}

fn fill_rect(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    r: RectF,
    color: D2D1_COLOR_F,
) {
    unsafe {
        brush.SetColor(&color);
        rt.FillRectangle(&to_d2d_rect(r), brush);
    }
}

fn fill_rounded_rect(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    r: RectF,
    radius: f32,
    color: D2D1_COLOR_F,
) {
    let rr = D2D1_ROUNDED_RECT {
        rect: to_d2d_rect(r),
        radiusX: radius,
        radiusY: radius,
    };
    unsafe {
        brush.SetColor(&color);
        rt.FillRoundedRectangle(&rr, brush);
    }
}

fn stroke_rounded_rect(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    r: RectF,
    radius: f32,
    color: D2D1_COLOR_F,
    stroke: f32,
) {
    let rr = D2D1_ROUNDED_RECT {
        rect: to_d2d_rect(r),
        radiusX: radius,
        radiusY: radius,
    };
    unsafe {
        brush.SetColor(&color);
        rt.DrawRoundedRectangle(&rr, brush, stroke, None);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_line(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    color: D2D1_COLOR_F,
    stroke: f32,
) {
    unsafe {
        brush.SetColor(&color);
        rt.DrawLine(
            D2D_POINT_2F { x: x0, y: y0 },
            D2D_POINT_2F { x: x1, y: y1 },
            brush,
            stroke,
            None,
        );
    }
}

fn draw_toggle_switch(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    rect: RectF,
    on: bool,
    palette: &ThemePalette,
) {
    let r = rect.height() * 0.5;
    fill_rounded_rect(
        rt,
        brush,
        rect,
        r,
        if on {
            palette.accent
        } else {
            palette.bg_button_hover
        },
    );
    let knob_r = r - 3.0;
    let cx = if on { rect.right - r } else { rect.left + r };
    let cy = rect.top + r;
    let ellipse = D2D1_ELLIPSE {
        point: D2D_POINT_2F { x: cx, y: cy },
        radiusX: knob_r,
        radiusY: knob_r,
    };
    unsafe {
        brush.SetColor(&D2D1_COLOR_F {
            r: 1.0,
            g: 1.0,
            b: 1.0,
            a: 0.96,
        });
        rt.FillEllipse(&ellipse, brush);
    }
}

fn draw_search_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    let ellipse = D2D1_ELLIPSE {
        point: D2D_POINT_2F {
            x: cx - 1.2,
            y: cy - 1.2,
        },
        radiusX: 4.5,
        radiusY: 4.5,
    };
    unsafe {
        brush.SetColor(&color);
        rt.DrawEllipse(&ellipse, brush, 1.35, None);
    }
    draw_line(
        rt,
        brush,
        cx + 2.1,
        cy + 2.1,
        cx + 5.6,
        cy + 5.6,
        color,
        1.45,
    );
}

fn draw_open_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    let s = 4.8;
    draw_line(rt, brush, cx - s, cy - s + 1.0, cx - s, cy + s, color, 1.3);
    draw_line(rt, brush, cx - s, cy + s, cx + s - 1.0, cy + s, color, 1.3);
    draw_line(
        rt,
        brush,
        cx + s - 1.0,
        cy + s,
        cx + s - 1.0,
        cy + 0.6,
        color,
        1.3,
    );
    draw_line(
        rt,
        brush,
        cx - s,
        cy - s + 1.0,
        cx - 0.6,
        cy - s + 1.0,
        color,
        1.3,
    );
    draw_line(rt, brush, cx - 0.5, cy + 0.5, cx + s, cy - s, color, 1.35);
    draw_line(rt, brush, cx + 1.2, cy - s, cx + s, cy - s, color, 1.35);
    draw_line(rt, brush, cx + s, cy - s, cx + s, cy - 1.2, color, 1.35);
}

fn draw_expand_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    let r = RectF::new(cx - 5.4, cy - 4.4, cx + 5.4, cy + 4.4);
    stroke_rounded_rect(rt, brush, r, 1.4, color, 1.3);
    draw_line(
        rt,
        brush,
        cx + 0.4,
        cy - 4.2,
        cx + 0.4,
        cy + 4.2,
        color,
        1.25,
    );
}

fn draw_copy_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    let back = RectF::new(cx - 5.0, cy - 5.0, cx + 1.8, cy + 2.2);
    let front = RectF::new(cx - 1.8, cy - 1.8, cx + 5.0, cy + 5.2);
    stroke_rounded_rect(rt, brush, back, 1.2, color, 1.25);
    stroke_rounded_rect(rt, brush, front, 1.2, color, 1.25);
}

fn draw_folder_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    let body = RectF::new(cx - 5.4, cy - 2.6, cx + 5.4, cy + 4.8);
    stroke_rounded_rect(rt, brush, body, 1.4, color, 1.3);
    draw_line(
        rt,
        brush,
        cx - 5.2,
        cy - 2.6,
        cx - 4.2,
        cy - 4.6,
        color,
        1.3,
    );
    draw_line(
        rt,
        brush,
        cx - 4.2,
        cy - 4.6,
        cx - 0.4,
        cy - 4.6,
        color,
        1.3,
    );
    draw_line(
        rt,
        brush,
        cx - 0.4,
        cy - 4.6,
        cx + 1.0,
        cy - 2.6,
        color,
        1.3,
    );
}

fn draw_play_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    draw_line(rt, brush, cx - 3.5, cy - 4.8, cx + 4.8, cy, color, 1.4);
    draw_line(rt, brush, cx + 4.8, cy, cx - 3.5, cy + 4.8, color, 1.4);
    draw_line(
        rt,
        brush,
        cx - 3.5,
        cy + 4.8,
        cx - 3.5,
        cy - 4.8,
        color,
        1.4,
    );
}

fn draw_stop_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    fill_rounded_rect(
        rt,
        brush,
        RectF::new(cx - 4.0, cy - 4.0, cx + 4.0, cy + 4.0),
        1.4,
        color,
    );
}

fn draw_revoke_shield_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    draw_shield_icon(rt, brush, cx, cy, color);
    draw_line(
        rt,
        brush,
        cx - 5.2,
        cy - 4.4,
        cx + 5.2,
        cy + 4.4,
        color,
        1.4,
    );
}

fn draw_history_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    let e = D2D1_ELLIPSE {
        point: D2D_POINT_2F { x: cx, y: cy },
        radiusX: 5.2,
        radiusY: 5.2,
    };
    unsafe {
        brush.SetColor(&color);
        rt.DrawEllipse(&e, brush, 1.35, None);
    }
    draw_line(rt, brush, cx, cy - 3.0, cx, cy, color, 1.35);
    draw_line(rt, brush, cx, cy, cx + 2.6, cy + 1.6, color, 1.35);
}

fn draw_close_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    r: f32,
    color: D2D1_COLOR_F,
) {
    draw_line(rt, brush, cx - r, cy - r, cx + r, cy + r, color, 1.45);
    draw_line(rt, brush, cx + r, cy - r, cx - r, cy + r, color, 1.45);
}

fn draw_lock_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    let body = RectF::new(cx - 4.4, cy - 0.8, cx + 4.4, cy + 5.4);
    stroke_rounded_rect(rt, brush, body, 1.4, color, 1.3);
    draw_line(
        rt,
        brush,
        cx - 2.5,
        cy - 0.8,
        cx - 2.5,
        cy - 3.8,
        color,
        1.3,
    );
    draw_line(
        rt,
        brush,
        cx + 2.5,
        cy - 0.8,
        cx + 2.5,
        cy - 3.8,
        color,
        1.3,
    );
    draw_line(
        rt,
        brush,
        cx - 2.5,
        cy - 3.8,
        cx + 2.5,
        cy - 3.8,
        color,
        1.3,
    );
}

fn draw_shield_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    draw_line(rt, brush, cx, cy - 5.6, cx + 4.8, cy - 3.6, color, 1.35);
    draw_line(
        rt,
        brush,
        cx + 4.8,
        cy - 3.6,
        cx + 4.2,
        cy + 1.6,
        color,
        1.35,
    );
    draw_line(rt, brush, cx + 4.2, cy + 1.6, cx, cy + 5.6, color, 1.35);
    draw_line(rt, brush, cx, cy + 5.6, cx - 4.2, cy + 1.6, color, 1.35);
    draw_line(
        rt,
        brush,
        cx - 4.2,
        cy + 1.6,
        cx - 4.8,
        cy - 3.6,
        color,
        1.35,
    );
    draw_line(rt, brush, cx - 4.8, cy - 3.6, cx, cy - 5.6, color, 1.35);
}

fn draw_pin_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    draw_line(
        rt,
        brush,
        cx - 3.4,
        cy - 4.8,
        cx + 3.4,
        cy - 4.8,
        color,
        1.35,
    );
    draw_line(
        rt,
        brush,
        cx - 2.2,
        cy - 4.8,
        cx - 2.6,
        cy + 0.6,
        color,
        1.3,
    );
    draw_line(
        rt,
        brush,
        cx + 2.2,
        cy - 4.8,
        cx + 2.6,
        cy + 0.6,
        color,
        1.3,
    );
    draw_line(
        rt,
        brush,
        cx - 4.4,
        cy + 0.6,
        cx + 4.4,
        cy + 0.6,
        color,
        1.35,
    );
    draw_line(rt, brush, cx, cy + 0.6, cx, cy + 5.4, color, 1.4);
}

fn draw_refresh_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    let ellipse = D2D1_ELLIPSE {
        point: D2D_POINT_2F { x: cx, y: cy },
        radiusX: 4.8,
        radiusY: 4.8,
    };
    unsafe {
        brush.SetColor(&color);
        rt.DrawEllipse(&ellipse, brush, 1.35, None);
    }
    draw_line(
        rt,
        brush,
        cx + 2.2,
        cy - 5.6,
        cx + 5.6,
        cy - 3.6,
        color,
        1.35,
    );
    draw_line(
        rt,
        brush,
        cx + 5.6,
        cy - 3.6,
        cx + 3.0,
        cy - 1.2,
        color,
        1.35,
    );
}

fn draw_settings_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    for (dy, knob_x) in [(-4.0, cx - 2.0), (0.0, cx + 2.2), (4.0, cx - 1.2)] {
        let y = cy + dy;
        draw_line(rt, brush, cx - 5.5, y, cx + 5.5, y, color, 1.3);
        let e = D2D1_ELLIPSE {
            point: D2D_POINT_2F { x: knob_x, y },
            radiusX: 1.7,
            radiusY: 1.7,
        };
        unsafe {
            brush.SetColor(&color);
            rt.FillEllipse(&e, brush);
        }
    }
}

fn draw_warning_icon(
    rt: &ID2D1HwndRenderTarget,
    brush: &ID2D1SolidColorBrush,
    cx: f32,
    cy: f32,
    color: D2D1_COLOR_F,
) {
    draw_line(rt, brush, cx, cy - 6.0, cx + 6.5, cy + 5.2, color, 1.4);
    draw_line(
        rt,
        brush,
        cx + 6.5,
        cy + 5.2,
        cx - 6.5,
        cy + 5.2,
        color,
        1.4,
    );
    draw_line(rt, brush, cx - 6.5, cy + 5.2, cx, cy - 6.0, color, 1.4);
    draw_line(rt, brush, cx, cy - 2.0, cx, cy + 1.6, color, 1.4);
    let dot = D2D1_ELLIPSE {
        point: D2D_POINT_2F { x: cx, y: cy + 3.4 },
        radiusX: 0.85,
        radiusY: 0.85,
    };
    unsafe {
        brush.SetColor(&color);
        rt.FillEllipse(&dot, brush);
    }
}

/// Decodes the embedded multi-size Portling icon resource (ID 1) into a crisp
/// premultiplied BGRA Direct2D bitmap with zero extra dependencies or binary bloat.
fn load_embedded_logo_bitmap(rt: &ID2D1HwndRenderTarget) -> Option<ID2D1Bitmap> {
    const SIZE: i32 = 48;
    unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(None).map(|h| HINSTANCE(h.0)).ok()?;
        let handle = LoadImageW(
            hinstance,
            PCWSTR(crate::tray::IDI_APP_ICON as usize as *const u16),
            IMAGE_ICON,
            SIZE,
            SIZE,
            LR_DEFAULTCOLOR,
        )
        .ok()?;
        let hicon = HICON(handle.0);

        let mut icon_info = ICONINFO::default();
        if GetIconInfo(hicon, &mut icon_info).is_err() {
            let _ = DestroyIcon(hicon);
            return None;
        }

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: SIZE,
                biHeight: -SIZE, // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut pixels = vec![0u8; (SIZE * SIZE * 4) as usize];
        let hdc = GetDC(HWND::default());
        let scanlines = GetDIBits(
            hdc,
            icon_info.hbmColor,
            0,
            SIZE as u32,
            Some(pixels.as_mut_ptr() as *mut core::ffi::c_void),
            &mut bmi,
            DIB_RGB_COLORS,
        );
        let _ = ReleaseDC(HWND::default(), hdc);

        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(icon_info.hbmColor);
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(icon_info.hbmMask);
        }
        let _ = DestroyIcon(hicon);

        if scanlines == 0 {
            return None;
        }

        // Convert straight BGRA to premultiplied BGRA for Direct2D.
        for px in pixels.as_chunks_mut::<4>().0 {
            let a = px[3] as u16;
            px[0] = ((px[0] as u16 * a) / 255) as u8;
            px[1] = ((px[1] as u16 * a) / 255) as u8;
            px[2] = ((px[2] as u16 * a) / 255) as u8;
        }

        let props = D2D1_BITMAP_PROPERTIES {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: 96.0,
            dpiY: 96.0,
        };
        rt.CreateBitmap(
            D2D_SIZE_U {
                width: SIZE as u32,
                height: SIZE as u32,
            },
            Some(pixels.as_ptr() as *const core::ffi::c_void),
            (SIZE * 4) as u32,
            &props,
        )
        .ok()
    }
}
