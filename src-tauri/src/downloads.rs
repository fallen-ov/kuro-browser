use crate::proxy;
use crate::security::{compute_file_sha256, AiConfig};
use crate::{storage, AppState};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tauri::{AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};

pub const DOWNLOADS_POPUP_LABEL: &str = "downloads-popup";
const POPUP_WIDTH: f64 = 368.0;
const POPUP_HEIGHT: f64 = 412.0;

static POPUP_SHOWN_AT_MS: AtomicU64 = AtomicU64::new(0);

fn last_popup_anchor_store() -> &'static Mutex<String> {
    static STORE: OnceLock<Mutex<String>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new("main".to_string()))
}

pub fn set_last_popup_anchor_window(win_label: &str) {
    if let Ok(mut g) = last_popup_anchor_store().lock() {
        *g = if win_label.trim().is_empty() {
            "main".to_string()
        } else {
            win_label.to_string()
        };
    }
}

pub fn last_popup_anchor_window() -> String {
    last_popup_anchor_store()
        .lock()
        .map(|g| {
            if g.is_empty() {
                "main".to_string()
            } else {
                g.clone()
            }
        })
        .unwrap_or_else(|_| "main".to_string())
}

fn now_millis_dl() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn user_cancelled_store() -> &'static Mutex<HashSet<i64>> {
    static STORE: OnceLock<Mutex<HashSet<i64>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashSet::new()))
}

fn fallback_cancel_store() -> &'static Mutex<HashMap<i64, Arc<AtomicBool>>> {
    static STORE: OnceLock<Mutex<HashMap<i64, Arc<AtomicBool>>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn mark_user_cancelled(id: i64) {
    if let Ok(mut s) = user_cancelled_store().lock() {
        s.insert(id);
    }
    if let Ok(map) = fallback_cancel_store().lock() {
        if let Some(flag) = map.get(&id) {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

pub fn is_user_cancelled(id: i64) -> bool {
    user_cancelled_store()
        .lock()
        .map(|s| s.contains(&id))
        .unwrap_or(false)
}

pub fn clear_user_cancelled(id: i64) {
    if let Ok(mut s) = user_cancelled_store().lock() {
        s.remove(&id);
    }
}

/// Ensures the lightweight Chrome-style floating downloads popup window exists (hidden initially).
pub fn ensure_downloads_popup(app: &AppHandle) -> Result<(), String> {
    if app.get_webview_window(DOWNLOADS_POPUP_LABEL).is_some() {
        return Ok(());
    }
    let popup = WebviewWindowBuilder::new(
        app,
        DOWNLOADS_POPUP_LABEL,
        WebviewUrl::App("downloads-popup.html".into()),
    )
    .title("Загрузки Kuro")
    .inner_size(POPUP_WIDTH, POPUP_HEIGHT)
    .decorations(false)
    .resizable(false)
    .skip_taskbar(true)
    .transparent(true)
    .shadow(false)
    .always_on_top(true)
    .additional_browser_args(crate::tabs::KURO_WEBVIEW2_ARGS)
    .disable_drag_drop_handler()
    .visible(false)
    .build()
    .map_err(|e| e.to_string())?;

    let app_h = app.clone();
    popup.on_window_event(move |ev| {
        if let WindowEvent::Focused(false) = ev {
            // Brief grace window right after opening so click events settle cleanly
            if now_millis_dl().saturating_sub(POPUP_SHOWN_AT_MS.load(Ordering::Relaxed)) > 260 {
                hide_downloads_popup(&app_h);
            }
        }
    });

    Ok(())
}

fn compute_downloads_popup_pos(
    win_x: f64,
    win_y: f64,
    win_w: f64,
    is_max: bool,
    mon_bounds: Option<(f64, f64, f64, f64)>,
) -> (f64, f64) {
    // Right-align cleanly under the top-right Downloads button (accounting for maximized 8px Windows border)
    let right_inset = if is_max { 26.0 } else { 18.0 };
    let top_inset = if is_max { 62.0 } else { 56.0 };

    let raw_x = win_x + win_w - POPUP_WIDTH - right_inset;
    let raw_y = win_y + top_inset;

    if let Some((mx, my, mw, mh)) = mon_bounds {
        let min_x = mx + 8.0;
        let max_x = (mx + mw - POPUP_WIDTH - 8.0).max(min_x);
        let min_y = my + 8.0;
        let max_y = (my + mh - POPUP_HEIGHT - 8.0).max(min_y);
        (raw_x.clamp(min_x, max_x), raw_y.clamp(min_y, max_y))
    } else {
        (raw_x, raw_y)
    }
}

pub fn position_downloads_popup(app: &AppHandle, anchor_window_label: &str) {
    let Some(popup) = app.get_webview_window(DOWNLOADS_POPUP_LABEL) else {
        return;
    };
    let anchor = app
        .get_window(anchor_window_label)
        .or_else(|| app.get_window("main"));
    let Some(win) = anchor else {
        return;
    };

    let scale = win.scale_factor().unwrap_or(1.0);
    let Ok(pos_phys) = win.outer_position() else {
        return;
    };
    let Ok(size_phys) = win.outer_size() else {
        return;
    };
    let is_max = win.is_maximized().unwrap_or(false);

    let win_x = pos_phys.x as f64 / scale;
    let win_y = pos_phys.y as f64 / scale;
    let win_w = size_phys.width as f64 / scale;

    let mon_bounds = win.current_monitor().ok().flatten().map(|m| {
        let mp = m.position();
        let ms = m.size();
        (
            mp.x as f64 / scale,
            mp.y as f64 / scale,
            ms.width as f64 / scale,
            ms.height as f64 / scale,
        )
    });

    let (target_x, target_y) = compute_downloads_popup_pos(win_x, win_y, win_w, is_max, mon_bounds);

    let _ = popup.set_size(LogicalSize::new(POPUP_WIDTH, POPUP_HEIGHT));
    let _ = popup.set_position(LogicalPosition::new(target_x, target_y));
}

pub fn show_downloads_popup(app: &AppHandle, anchor_window_label: &str, focus: bool) -> Result<(), String> {
    set_last_popup_anchor_window(anchor_window_label);
    ensure_downloads_popup(app)?;
    position_downloads_popup(app, anchor_window_label);
    if let Some(popup) = app.get_webview_window(DOWNLOADS_POPUP_LABEL) {
        POPUP_SHOWN_AT_MS.store(now_millis_dl(), Ordering::Relaxed);
        #[cfg(windows)]
        {
            let _ = popup.with_webview(|pwv| crate::tabs::resume_platform_webview(pwv));
        }
        let _ = popup.show();
        if focus {
            let _ = popup.set_focus();
        }
        let _ = app.emit_to(DOWNLOADS_POPUP_LABEL, "kuro-popup-opened", ());
    }
    Ok(())
}

pub fn hide_downloads_popup(app: &AppHandle) {
    let _ = app.emit_to(DOWNLOADS_POPUP_LABEL, "kuro-popup-prepare", ());
    if let Some(popup) = app.get_webview_window(DOWNLOADS_POPUP_LABEL) {
        let _ = popup.hide();
        #[cfg(windows)]
        {
            let _ = popup.with_webview(|pwv| crate::tabs::suspend_platform_webview_if_silent(pwv));
        }
    }
}

pub fn toggle_downloads_popup(app: &AppHandle, anchor_window_label: &str) -> Result<bool, String> {
    ensure_downloads_popup(app)?;
    if let Some(popup) = app.get_webview_window(DOWNLOADS_POPUP_LABEL) {
        if popup.is_visible().unwrap_or(false) {
            hide_downloads_popup(app);
            return Ok(false);
        }
    }
    show_downloads_popup(app, anchor_window_label, true)?;
    Ok(true)
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    let upper = stem.trim().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn sanitize_download_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|&c| {
            c >= ' '
                && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        .take(180)
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        return "download".to_string();
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    if is_windows_reserved_stem(stem) {
        format!("_{}", trimmed)
    } else {
        trimmed.to_string()
    }
}

fn resolve_writable_download_path(preferred: &str, filename: &str) -> PathBuf {
    let safe_name = sanitize_download_filename(filename);
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
    let dl_dir = PathBuf::from(home).join("Downloads");
    let _ = std::fs::create_dir_all(&dl_dir);

    let base = if !preferred.trim().is_empty() {
        let p = PathBuf::from(preferred.trim());
        let has_traversal = p.components().any(|c| matches!(c, std::path::Component::ParentDir));
        let preferred_str = preferred.trim();
        let after_drive = if preferred_str.len() >= 2
            && preferred_str.as_bytes()[0].is_ascii_alphabetic()
            && preferred_str.as_bytes()[1] == b':'
        {
            &preferred_str[2..]
        } else {
            preferred_str
        };
        let has_ads = after_drive.contains(':') || preferred_str.starts_with(r"\\");
        let in_dl = if !has_traversal && !has_ads {
            if let (Some(parent), Ok(dl_canon)) = (p.parent(), std::fs::canonicalize(&dl_dir)) {
                std::fs::canonicalize(parent)
                    .map(|pc| pc.starts_with(&dl_canon))
                    .unwrap_or(false)
            } else {
                false
            }
        } else {
            false
        };
        if in_dl {
            p
        } else {
            dl_dir.join(&safe_name)
        }
    } else {
        dl_dir.join(&safe_name)
    };

    if let Some(parent) = base.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    if !base.exists() {
        return base;
    }

    let parent = base.parent().unwrap_or_else(|| dl_dir.as_path());
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("download");
    let ext = base.extension().and_then(|s| s.to_str()).unwrap_or("");

    for i in 1..=99 {
        let candidate_name = if ext.is_empty() {
            format!("{} ({})", stem, i)
        } else {
            format!("{} ({}).{}", stem, i, ext)
        };
        let candidate = parent.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    let ts = now_millis_dl();
    let fallback_name = if ext.is_empty() {
        format!("{}-{}", stem, ts)
    } else {
        format!("{}-{}.{}", stem, ts, ext)
    };
    parent.join(fallback_name)
}

/// Automatic streaming HTTP fallback when WebView2 silently drops an `.msi`/`.exe`
/// download (e.g. SmartScreen / transient policy interrupt) while the user did NOT cancel.
pub fn spawn_reqwest_fallback_download(
    app: AppHandle,
    dl_id: i64,
    url: String,
    filename: String,
    preferred_path: String,
) {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut map) = fallback_cancel_store().lock() {
        map.insert(dl_id, cancel_flag.clone());
    }

    tauri::async_runtime::spawn(async move {
        let active_proxy = app
            .state::<AppState>()
            .active_proxy
            .lock()
            .ok()
            .and_then(|g| g.clone());

        let initial_is_local = url::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(crate::hardening::is_local_host))
            .unwrap_or(false);

        let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error("Слишком много перенаправлений при скачивании");
            }
            let next_url = attempt.url();
            if crate::hardening::validate_navigation_url(next_url.as_str()).is_err() {
                return attempt.error("Заблокировано опасное перенаправление загрузки");
            }
            if !initial_is_local
                && next_url
                    .host_str()
                    .is_some_and(crate::hardening::is_local_host)
            {
                return attempt.error("Заблокировано перенаправление на локальный адрес");
            }
            attempt.follow()
        });

        let mut builder = reqwest::Client::builder()
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0")
            .redirect(redirect_policy)
            .connect_timeout(std::time::Duration::from_secs(20));

        if let Some(ref prof) = active_proxy {
            if let Ok(p_url) = proxy::build_webview_proxy_url(prof) {
                if let Ok(rp) = reqwest::Proxy::all(p_url.as_str()) {
                    builder = builder.proxy(rp);
                }
            }
        }

        let client = match builder.build() {
            Ok(c) => c,
            Err(_) => {
                finish_fallback_failed(&app, dl_id);
                return;
            }
        };

        let mut resp = match client.get(&url).send().await {
            Ok(r) if r.status().is_success() => r,
            _ => {
                finish_fallback_failed(&app, dl_id);
                return;
            }
        };

        let total = resp.content_length().unwrap_or(0) as i64;
        let dest_path = resolve_writable_download_path(&preferred_path, &filename);
        let dest_str = dest_path.to_string_lossy().to_string();
        let actual_name = dest_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&filename)
            .to_string();

        let file = match File::create(&dest_path) {
            Ok(f) => f,
            Err(_) => {
                finish_fallback_failed(&app, dl_id);
                return;
            }
        };
        let mut writer = BufWriter::new(file);

        let now0 = now_millis_dl();
        start_download_metrics(dl_id, now0);
        if let Ok(conn) = app.state::<AppState>().db.lock() {
            let _ = conn.execute(
                "UPDATE downloads SET path = ?1, filename = ?2, received_bytes = 0, total_bytes = CASE WHEN ?3 > 0 THEN ?3 ELSE total_bytes END, state = 'in_progress' WHERE id = ?4",
                rusqlite::params![dest_str, actual_name, total, dl_id],
            );
        }
        emit_download_update(&app, dl_id);

        let mut received: i64 = 0;
        let mut last_emit = now0;

        loop {
            if cancel_flag.load(Ordering::Relaxed) || is_user_cancelled(dl_id) {
                drop(writer);
                let _ = std::fs::remove_file(&dest_path);
                finish_fallback_failed(&app, dl_id);
                return;
            }

            match resp.chunk().await {
                Ok(Some(bytes)) => {
                    if writer.write_all(&bytes).is_err() {
                        drop(writer);
                        let _ = std::fs::remove_file(&dest_path);
                        finish_fallback_failed(&app, dl_id);
                        return;
                    }
                    received += bytes.len() as i64;
                    let now = now_millis_dl();
                    if now.saturating_sub(last_emit) >= 100 {
                        last_emit = now;
                        update_download_metrics(dl_id, received, total, now);
                        if let Ok(conn) = app.state::<AppState>().db.lock() {
                            storage::update_download_progress(
                                &conn,
                                dl_id,
                                received,
                                total,
                                "in_progress",
                            );
                        }
                        emit_download_update(&app, dl_id);
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    drop(writer);
                    let _ = std::fs::remove_file(&dest_path);
                    finish_fallback_failed(&app, dl_id);
                    return;
                }
            }
        }

        let _ = writer.flush();
        drop(writer);

        if let Ok(mut map) = fallback_cancel_store().lock() {
            map.remove(&dl_id);
        }
        clear_download_metrics(dl_id);
        clear_user_cancelled(dl_id);

        let final_size = if received > 0 { received } else { total.max(0) };
        if let Ok(conn) = app.state::<AppState>().db.lock() {
            storage::update_download_progress(&conn, dl_id, final_size, final_size, "completed");
        }
        emit_download_update(&app, dl_id);
        spawn_download_security_scan(app, dl_id, actual_name, dest_str);
    });
}

fn finish_fallback_failed(app: &AppHandle, dl_id: i64) {
    if let Ok(mut map) = fallback_cancel_store().lock() {
        map.remove(&dl_id);
    }
    clear_download_metrics(dl_id);
    clear_user_cancelled(dl_id);
    if let Ok(conn) = app.state::<AppState>().db.lock() {
        if let Some(item) = storage::get_download_by_id(&conn, dl_id) {
            storage::update_download_progress(
                &conn,
                dl_id,
                item.received_bytes,
                item.total_bytes,
                "cancelled",
            );
        }
    }
    emit_download_update(app, dl_id);
}

#[derive(Clone, Copy, Debug)]
struct LiveDownloadMetrics {
    started_ms: u64,
    last_ms: u64,
    last_bytes: i64,
    ewma_speed_bps: f64,
    speed_bps: u64,
    eta_secs: i64,
}

fn metrics_store() -> &'static Mutex<HashMap<i64, LiveDownloadMetrics>> {
    static STORE: OnceLock<Mutex<HashMap<i64, LiveDownloadMetrics>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn start_download_metrics(id: i64, now_ms: u64) {
    if let Ok(mut map) = metrics_store().lock() {
        map.insert(
            id,
            LiveDownloadMetrics {
                started_ms: now_ms,
                last_ms: now_ms,
                last_bytes: 0,
                ewma_speed_bps: 0.0,
                speed_bps: 0,
                eta_secs: -1,
            },
        );
    }
}

pub fn update_download_metrics(
    id: i64,
    received_bytes: i64,
    total_bytes: i64,
    now_ms: u64,
) -> (u64, i64) {
    let mut map = match metrics_store().lock() {
        Ok(g) => g,
        Err(_) => return (0, -1),
    };
    let entry = map.entry(id).or_insert(LiveDownloadMetrics {
        started_ms: now_ms,
        last_ms: now_ms,
        last_bytes: 0,
        ewma_speed_bps: 0.0,
        speed_bps: 0,
        eta_secs: -1,
    });

    let dt_ms = now_ms.saturating_sub(entry.last_ms);
    let d_bytes = received_bytes.saturating_sub(entry.last_bytes).max(0);
    let total_elapsed_ms = now_ms.saturating_sub(entry.started_ms);

    if dt_ms >= 80 && d_bytes > 0 {
        let inst_bps = (d_bytes as f64) / (dt_ms as f64 / 1000.0);
        if entry.ewma_speed_bps <= 1.0 {
            let avg_bps = if total_elapsed_ms >= 100 {
                (received_bytes.max(0) as f64) / (total_elapsed_ms as f64 / 1000.0)
            } else {
                inst_bps
            };
            entry.ewma_speed_bps = avg_bps;
        } else {
            entry.ewma_speed_bps = 0.35 * inst_bps + 0.65 * entry.ewma_speed_bps;
        }
        entry.last_ms = now_ms;
        entry.last_bytes = received_bytes;
    } else if entry.ewma_speed_bps <= 1.0 && total_elapsed_ms >= 120 && received_bytes > 0 {
        entry.ewma_speed_bps = (received_bytes as f64) / (total_elapsed_ms as f64 / 1000.0);
    }

    entry.speed_bps = entry.ewma_speed_bps.round().max(0.0) as u64;
    entry.eta_secs = if total_bytes > 0 && received_bytes >= total_bytes {
        0
    } else if total_bytes > received_bytes && entry.speed_bps > 0 {
        let remaining = (total_bytes - received_bytes) as f64;
        (remaining / entry.speed_bps as f64).ceil().max(1.0) as i64
    } else {
        -1
    };

    (entry.speed_bps, entry.eta_secs)
}

pub fn clear_download_metrics(id: i64) {
    if let Ok(mut map) = metrics_store().lock() {
        map.remove(&id);
    }
}

pub fn attach_live_metrics(item: &mut storage::DownloadItem) {
    if item.state != "in_progress" {
        item.speed_bps = 0;
        item.eta_secs = -1;
        return;
    }
    if let Ok(map) = metrics_store().lock() {
        if let Some(m) = map.get(&item.id) {
            item.speed_bps = m.speed_bps;
            item.eta_secs = m.eta_secs;
        }
    }
}

#[cfg(windows)]
mod win_ops {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2DownloadOperation;

    thread_local! {
        static ACTIVE_OPS: RefCell<HashMap<i64, ICoreWebView2DownloadOperation>> =
            RefCell::new(HashMap::new());
    }

    pub fn register(id: i64, op: ICoreWebView2DownloadOperation) {
        ACTIVE_OPS.with(|m| {
            m.borrow_mut().insert(id, op);
        });
    }

    pub fn unregister(id: i64) {
        ACTIVE_OPS.with(|m| {
            m.borrow_mut().remove(&id);
        });
    }

    pub fn cancel(id: i64) -> bool {
        ACTIVE_OPS.with(|m| {
            if let Some(op) = m.borrow().get(&id) {
                unsafe { op.Cancel() }.is_ok()
            } else {
                false
            }
        })
    }
}

#[cfg(windows)]
pub fn register_active_download(
    id: i64,
    op: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2DownloadOperation,
) {
    win_ops::register(id, op);
}

#[cfg(windows)]
pub fn unregister_active_download(id: i64) {
    win_ops::unregister(id);
}

pub fn cancel_active_download(app: &AppHandle, id: i64) -> Result<(), String> {
    mark_user_cancelled(id);
    #[cfg(windows)]
    {
        let app_clone = app.clone();
        app.run_on_main_thread(move || {
            let _ = win_ops::cancel(id);
            win_ops::unregister(id);
            clear_download_metrics(id);
            if let Ok(conn) = app_clone.state::<AppState>().db.lock() {
                if let Some(item) = storage::get_download_by_id(&conn, id) {
                    storage::update_download_progress(
                        &conn,
                        id,
                        item.received_bytes,
                        item.total_bytes,
                        "cancelled",
                    );
                }
            }
            emit_download_update(&app_clone, id);
        })
        .map_err(|e| e.to_string())?;
    }
    #[cfg(not(windows))]
    {
        let _ = (app, id);
    }
    Ok(())
}

pub fn emit_download_update(app: &AppHandle, id: i64) {
    let item = app
        .state::<AppState>()
        .db
        .lock()
        .ok()
        .and_then(|conn| storage::get_download_by_id(&conn, id));
    if let Some(mut dl) = item {
        attach_live_metrics(&mut dl);
        let _ = app.emit("kuro-download-update", dl);
    }
}

pub fn read_security_settings(app: &AppHandle) -> (String, AiConfig) {
    let settings = app
        .state::<AppState>()
        .db
        .lock()
        .map(|conn| storage::get_all_settings(&conn))
        .unwrap_or_default();

    let vault = &app.state::<AppState>().vault;
    let vt_key = vault.decrypt_secret(settings.get("vt_api_key").map(|s| s.as_str()).unwrap_or(""));
    let ai_cfg = AiConfig {
        provider: settings
            .get("ai_provider")
            .cloned()
            .unwrap_or_else(|| "gemini".to_string()),
        api_key: vault.decrypt_secret(settings.get("ai_api_key").map(|s| s.as_str()).unwrap_or("")),
        model: settings.get("ai_model").cloned().unwrap_or_default(),
        base_url: settings.get("ai_base_url").cloned().unwrap_or_default(),
    };
    (vt_key, ai_cfg)
}

pub fn spawn_download_security_scan(app: AppHandle, id: i64, filename: String, path: String) {
    tauri::async_runtime::spawn(async move {
        if let Ok(conn) = app.state::<AppState>().db.lock() {
            storage::update_download_security(
                &conn,
                id,
                "",
                "scanning",
                0,
                0,
                0,
                "Вычисляю SHA-256 и проверяю через VirusTotal...",
                "",
            );
        }
        emit_download_update(&app, id);

        let path_buf = PathBuf::from(&path);
        let hash_res = tokio::task::spawn_blocking(move || compute_file_sha256(&path_buf)).await;

        let sha256 = match hash_res {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => {
                if let Ok(conn) = app.state::<AppState>().db.lock() {
                    storage::update_download_security(
                        &conn,
                        id,
                        "",
                        "error",
                        0,
                        0,
                        0,
                        &format!("Не удалось прочитать файл для SHA-256: {}", e),
                        "",
                    );
                }
                emit_download_update(&app, id);
                return;
            }
            Err(e) => {
                if let Ok(conn) = app.state::<AppState>().db.lock() {
                    storage::update_download_security(
                        &conn,
                        id,
                        "",
                        "error",
                        0,
                        0,
                        0,
                        &format!("Ошибка фоновой задачи SHA-256: {}", e),
                        "",
                    );
                }
                emit_download_update(&app, id);
                return;
            }
        };

        let (vt_key, ai_cfg) = read_security_settings(&app);
        let report = app
            .state::<AppState>()
            .security
            .scan_file_hash(&filename, &sha256, &vt_key, &ai_cfg)
            .await;

        if let Ok(conn) = app.state::<AppState>().db.lock() {
            storage::update_download_security(
                &conn,
                id,
                &sha256,
                &report.status,
                report.malicious as i64,
                report.suspicious as i64,
                report.total as i64,
                &report.summary,
                &report.ai_explanation,
            );
        }
        emit_download_update(&app, id);
    });
}

pub fn show_in_folder(path: &str) -> Result<(), String> {
    let safe_path = crate::hardening::validate_openable_folder_path(path)?;
    let path_str = safe_path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("explorer.exe")
            .raw_arg(format!("/select,\"{}\"", path_str.replace('"', "")))
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(windows)]
#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut core::ffi::c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

/// Safely opens a validated local file via direct Win32 `ShellExecuteW` (NO `cmd /C start` shell
/// interpolation, completely immune to filename command injection like `& calc.exe`).
fn shell_execute_open_clean_path(clean: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let op: Vec<u16> = std::ffi::OsStr::new("open")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let file_w: Vec<u16> = std::ffi::OsStr::new(clean)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // SW_SHOWNORMAL
            )
        };
        if rc <= 32 {
            return Err(format!("Не удалось открыть файл (код Win32: {})", rc));
        }
    }
    #[cfg(not(windows))]
    {
        let _ = clean;
    }
    Ok(())
}

pub fn open_file_os(path: &str) -> Result<(), String> {
    let safe_path = crate::hardening::validate_download_path(path, true)?;
    let clean = safe_path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();
    shell_execute_open_clean_path(&clean)
}

/// Safely opens a validated PNG screenshot inside `%USERPROFILE%\Pictures\Kuro Screenshots` or `Downloads`.
pub fn open_screenshot_os(path: &str) -> Result<(), String> {
    let safe_path = crate::hardening::validate_screenshot_path(path, true)?;
    let clean = safe_path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();
    shell_execute_open_clean_path(&clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_smoothed_download_speed_and_eta() {
        let id = 999_001;
        start_download_metrics(id, 10_000);
        // 5 MB received after 1 second out of 25 MB -> ~5 MB/s, ~4s ETA
        let (bps1, eta1) = update_download_metrics(id, 5_000_000, 25_000_000, 11_000);
        assert_eq!(bps1, 5_000_000);
        assert_eq!(eta1, 4);

        // Unknown total size -> valid speed, eta = -1
        let (bps2, eta2) = update_download_metrics(id, 10_000_000, 0, 12_000);
        assert!(bps2 >= 4_500_000);
        assert_eq!(eta2, -1);

        clear_download_metrics(id);
    }

    #[test]
    fn sanitizes_windows_reserved_and_unsafe_download_filenames() {
        assert_eq!(sanitize_download_filename("CON"), "_CON");
        assert_eq!(sanitize_download_filename("con.txt"), "_con.txt");
        assert_eq!(sanitize_download_filename("NUL.exe"), "_NUL.exe");
        assert_eq!(sanitize_download_filename("COM1.log"), "_COM1.log");
        assert_eq!(sanitize_download_filename("LPT9"), "_LPT9");
        assert_eq!(sanitize_download_filename("report:v1*?.pdf"), "reportv1.pdf");
        assert_eq!(sanitize_download_filename("../../../evil.msi"), "evil.msi");
        assert_eq!(sanitize_download_filename("..."), "download");
        assert_eq!(sanitize_download_filename("Kuro-1.3.2-Setup.msi"), "Kuro-1.3.2-Setup.msi");
    }

    #[test]
    fn positions_downloads_popup_on_negative_coord_secondary_monitors() {
        // Left monitor at x = -1920..0, y = 0..1080, maximized window
        let (x_left, y_left) = compute_downloads_popup_pos(
            -1920.0,
            0.0,
            1920.0,
            true,
            Some((-1920.0, 0.0, 1920.0, 1080.0)),
        );
        assert!(x_left < 0.0, "popup must stay on left monitor, got {}", x_left);
        assert!((x_left - (-394.0)).abs() < 0.5);
        assert!((y_left - 62.0).abs() < 0.5);

        // Top monitor at x = 0..1920, y = -1080..0
        let (x_top, y_top) = compute_downloads_popup_pos(
            100.0,
            -980.0,
            1280.0,
            false,
            Some((0.0, -1080.0, 1920.0, 1080.0)),
        );
        assert!(y_top < 0.0, "popup must stay on upper monitor, got {}", y_top);
        assert!((x_top - (100.0 + 1280.0 - POPUP_WIDTH - 18.0)).abs() < 0.5);
        assert!((y_top - (-980.0 + 56.0)).abs() < 0.5);

        // Window dragged partially past right edge clamps inside monitor bounds
        let (x_clamped, _) = compute_downloads_popup_pos(
            1800.0,
            100.0,
            1280.0,
            false,
            Some((0.0, 0.0, 1920.0, 1080.0)),
        );
        assert!((x_clamped - (1920.0 - POPUP_WIDTH - 8.0)).abs() < 0.5);
    }

    #[test]
    fn tracks_last_popup_anchor_window_cleanly() {
        set_last_popup_anchor_window("window-2");
        assert_eq!(last_popup_anchor_window(), "window-2");
        set_last_popup_anchor_window("");
        assert_eq!(last_popup_anchor_window(), "main");
    }
}
