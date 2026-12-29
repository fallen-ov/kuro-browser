mod adblock_engine;
mod ai_chat;
mod chrome_import;
mod crypto_vault;
mod default_browser;
mod downloads;
mod hardening;
mod media_store;
mod proxy;
mod security;
mod storage;
mod sync;
mod tabs;
mod theme_inject;
mod updater;

use adblock_engine::{AdblockManager, AdblockStatus};
use ai_chat::{AiChatClient, TabContext};
use crypto_vault::{AdminAuthManager, CryptoVault};
use rusqlite::Connection;
use security::SecurityEngine;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use sync::{CloudSyncClient, EncryptedVault, SyncConfig, SyncResult};
use tauri::webview::WebviewBuilder;
use tauri::window::{Color, WindowBuilder};
use tauri::{
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, State, Theme, Webview, WebviewUrl,
    WindowEvent,
};
use tabs::{
    apply_layout_snapshot, apply_webview2_dark_profile, chrome_webview_label,
    extract_webview_context, native_nav_action, native_set_muted, normalize_url, now_unix_secs,
    open_or_navigate_site, sync_window_layout, tab_webview_label, TabManager, TabMeta,
    TabsSleptPayload, WindowTabs,
};

pub(crate) struct AppState {
    pub(crate) tabs: Mutex<TabManager>,
    pub(crate) db: Mutex<Connection>,
    pub(crate) vault: CryptoVault,
    pub(crate) admin_auth: AdminAuthManager,
    pub(crate) binary_sha256: String,
    pub(crate) binary_size: u64,
    pub(crate) security: SecurityEngine,
    pub(crate) adblock: AdblockManager,
    pub(crate) ai_chat: AiChatClient,
    pub(crate) sync_client: CloudSyncClient,
    pub(crate) active_proxy: Mutex<Option<storage::ProxyProfile>>,
    pub(crate) active_tunnel_kind: Mutex<String>, // "direct" | "proxy" | "vpn"
    pub(crate) app_data_dir: PathBuf,
    pub(crate) auto_sleep_minutes: AtomicU64,
    pub(crate) mono_google: AtomicBool,
    pub(crate) force_dark_sites: AtomicBool,
    pub(crate) https_only: AtomicBool,
    pub(crate) privacy_shield: AtomicBool,
    pub(crate) lockdown_mode: AtomicBool,
    pub(crate) launch_url: Mutex<Option<String>>,
    pub(crate) last_verified_update: Mutex<Option<updater::UpdateCheckResult>>,
}

fn caller_window_label(webview: &Webview) -> String {
    webview.window().label().to_string()
}

fn is_incognito_window(win_label: &str) -> bool {
    win_label.starts_with("incognito-")
}

/// Ensures privileged commands (settings, admin, sync, updater, proxy, Chrome import) can ONLY
/// be invoked from trusted Kuro chrome webviews (never from `downloads-popup` or `intro-splash`).
fn ensure_chrome_caller(webview: &Webview) -> Result<(), String> {
    let lbl = webview.label();
    if lbl == "chrome" || lbl.starts_with("chrome-") {
        Ok(())
    } else {
        Err("Недостаточно прав для выполнения команды из этого окна".into())
    }
}

/// IMPORTANT: Must be `async fn` so it runs on Tokio's worker thread pool and NEVER deadlocks
/// `window.add_child(...)` on Windows WebView2's main UI thread!
#[tauri::command]
async fn navigate_tab(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    tab_id: u32,
    raw_url: String,
) -> Result<String, String> {
    let win_label = caller_window_label(&webview);
    if let Err(reason) = hardening::validate_navigation_url(&raw_url) {
        if let Ok(conn) = state.db.lock() {
            storage::log_security_event(
                &conn,
                "critical",
                "exploit",
                &format!("Отклонён опасный URL в адресной строке: {} ({})", raw_url, reason),
            );
        }
        return Err(reason);
    }
    let normalized = normalize_url(&raw_url);
    let enforce_https = state.https_only.load(Ordering::Relaxed)
        || state.lockdown_mode.load(Ordering::Relaxed);
    let url = hardening::upgrade_to_https_if_needed(&normalized, enforce_https);
    let label = tab_webview_label(&win_label, tab_id);
    let now = now_unix_secs();

    let saved_domain_zoom = if url != "kuro://newtab" {
        state
            .db
            .lock()
            .ok()
            .and_then(|conn| storage::get_site_zoom(&conn, &url))
    } else {
        None
    };

    let (snap, is_incognito, zoom) = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let ws = mgr.get_or_init_window(&win_label);
        if let Some(prev_active) = ws.active_id {
            if prev_active != tab_id {
                if let Some(pt) = ws.tabs.get_mut(&prev_active) {
                    pt.last_active_at = now;
                }
            }
        }
        ws.active_id = Some(tab_id);
        let prev = ws.tabs.get(&tab_id).cloned();
        let prev_domain = prev
            .as_ref()
            .and_then(|t| storage::extract_domain_from_url(&t.url));
        let next_domain = storage::extract_domain_from_url(&url);
        let zoom = if url == "kuro://newtab" {
            1.0
        } else if let Some(sz) = saved_domain_zoom {
            sz
        } else if prev_domain.is_some() && prev_domain == next_domain {
            prev.as_ref().map(|t| t.zoom).unwrap_or(1.0)
        } else {
            1.0
        };
        let pinned = prev.as_ref().map(|t| t.pinned).unwrap_or(false);
        let muted = prev.as_ref().map(|t| t.muted).unwrap_or(false);
        ws.tabs.insert(
            tab_id,
            TabMeta {
                id: tab_id,
                label: label.clone(),
                url: url.clone(),
                title: if url == "kuro://newtab" {
                    "New Tab".to_string()
                } else {
                    url.clone()
                },
                favicon: String::new(),
                pinned,
                sleeping: false,
                soft_suspended: false,
                muted,
                zoom,
                last_history_url: String::new(),
                last_active_at: now,
            },
        );
        (ws.snapshot(), ws.is_incognito, zoom)
    };

    if url != "kuro://newtab" {
        open_or_navigate_site(&app, &snap, is_incognito, tab_id, &label, &url, zoom, true)?;
    } else {
        tabs::release_visible_tab_label(&label);
        if let Some(existing) = app.get_webview(&label) {
            let _ = existing.close();
        }
        sync_window_layout(&app, &snap);
    }

    Ok(url)
}

#[tauri::command]
async fn switch_tab(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    tab_id: u32,
) -> Result<(), String> {
    let win_label = caller_window_label(&webview);
    let now = now_unix_secs();

    let (snap, is_incognito, wake_target) = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let ws = mgr.get_or_init_window(&win_label);
        if let Some(prev_active) = ws.active_id {
            if prev_active != tab_id {
                if let Some(pt) = ws.tabs.get_mut(&prev_active) {
                    pt.last_active_at = now;
                }
            }
        }
        ws.active_id = Some(tab_id);
        let target = if let Some(tab) = ws.tabs.get_mut(&tab_id) {
            tab.sleeping = false;
            tab.soft_suspended = false;
            tab.last_active_at = now;
            if tab.url != "kuro://newtab" {
                Some((tab.label.clone(), tab.url.clone(), tab.zoom))
            } else {
                None
            }
        } else {
            None
        };
        (ws.snapshot(), ws.is_incognito, target)
    };

    if let Some((label, url, zoom)) = wake_target {
        open_or_navigate_site(&app, &snap, is_incognito, tab_id, &label, &url, zoom, false)?;
    } else {
        sync_window_layout(&app, &snap);
    }
    Ok(())
}

#[tauri::command]
async fn close_tab(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    tab_id: u32,
) -> Result<(), String> {
    let win_label = caller_window_label(&webview);

    let (removed_label, snap) = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let ws = mgr.get_or_init_window(&win_label);
        let removed = ws.tabs.remove(&tab_id).map(|t| t.label);
        if ws.active_id == Some(tab_id) {
            ws.active_id = None;
        }
        (removed, ws.snapshot())
    };

    if let Some(label) = removed_label {
        tabs::release_visible_tab_label(&label);
        if let Some(wv) = app.get_webview(&label) {
            let _ = wv.close();
        }
    }
    sync_window_layout(&app, &snap);
    Ok(())
}

#[tauri::command]
async fn toggle_tab_mute(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    tab_id: u32,
) -> Result<bool, String> {
    let win_label = caller_window_label(&webview);
    let (label, next_muted) = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let ws = mgr.get_or_init_window(&win_label);
        let Some(tab) = ws.tabs.get_mut(&tab_id) else {
            return Ok(false);
        };
        tab.muted = !tab.muted;
        (tab.label.clone(), tab.muted)
    };
    if let Some(wv) = app.get_webview(&label) {
        native_set_muted(&wv, next_muted)?;
    }
    Ok(next_muted)
}

#[tauri::command]
async fn reload_tab(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    tab_id: u32,
) -> Result<(), String> {
    let win_label = caller_window_label(&webview);
    let label = {
        let mgr = state.tabs.lock().map_err(|_| "lock error")?;
        mgr.windows
            .get(&win_label)
            .and_then(|ws| ws.tabs.get(&tab_id).map(|t| t.label.clone()))
    };
    if let Some(lbl) = label {
        if let Some(wv) = app.get_webview(&lbl) {
            native_nav_action(&wv, "reload")?;
        }
    }
    Ok(())
}

#[tauri::command]
async fn sleep_tab(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    tab_id: u32,
) -> Result<bool, String> {
    let win_label = caller_window_label(&webview);
    let close_label = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let ws = mgr.get_or_init_window(&win_label);
        if ws.active_id == Some(tab_id) {
            return Ok(false);
        }
        if let Some(tab) = ws.tabs.get_mut(&tab_id) {
            if !tab.sleeping && tab.url != "kuro://newtab" {
                tab.sleeping = true;
                Some(tab.label.clone())
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(label) = close_label {
        tabs::release_visible_tab_label(&label);
        if let Some(wv) = app.get_webview(&label) {
            let _ = wv.close();
        }
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
async fn sleep_inactive_tabs(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    let win_label = caller_window_label(&webview);
    let labels_to_close = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let ws = mgr.get_or_init_window(&win_label);
        let active = ws.active_id;
        let mut labels = Vec::new();
        for (id, tab) in ws.tabs.iter_mut() {
            if Some(*id) != active && !tab.sleeping && tab.url != "kuro://newtab" {
                tab.sleeping = true;
                labels.push(tab.label.clone());
            }
        }
        labels
    };

    let count = labels_to_close.len();
    for label in labels_to_close {
        tabs::release_visible_tab_label(&label);
        if let Some(wv) = app.get_webview(&label) {
            let _ = wv.close();
        }
    }
    tabs::trim_rust_working_set();
    Ok(count)
}

#[tauri::command]
async fn optimize_memory_now(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    let candidates: Vec<(String, String, u32, String, bool)> = {
        let mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let mut out = Vec::new();
        for ws in mgr.windows.values() {
            for (id, tab) in &ws.tabs {
                if Some(*id) != ws.active_id && !tab.sleeping && tab.url != "kuro://newtab" {
                    out.push((
                        ws.window_label.clone(),
                        ws.chrome_label.clone(),
                        *id,
                        tab.label.clone(),
                        tab.pinned,
                    ));
                }
            }
        }
        out
    };

    let mut to_hibernate: Vec<(String, String, u32, String)> = Vec::new();
    for (win_lbl, chrome_lbl, id, tab_lbl, pinned) in candidates {
        if let Some(wv) = app.get_webview(&tab_lbl) {
            if tabs::native_is_playing_audio(&wv).await {
                continue;
            }
            if pinned {
                // Keep pinned tabs alive but frozen in deep low-RAM suspended state
                tabs::native_suspend_if_silent(&wv);
            } else {
                to_hibernate.push((win_lbl, chrome_lbl, id, tab_lbl));
            }
        }
    }

    let mut per_chrome: std::collections::HashMap<String, Vec<u32>> =
        std::collections::HashMap::new();
    if !to_hibernate.is_empty() {
        if let Ok(mut mgr) = state.tabs.lock() {
            for (win_lbl, chrome_lbl, id, _) in &to_hibernate {
                if let Some(ws) = mgr.windows.get_mut(win_lbl) {
                    if ws.active_id != Some(*id) {
                        if let Some(t) = ws.tabs.get_mut(id) {
                            t.sleeping = true;
                            per_chrome.entry(chrome_lbl.clone()).or_default().push(*id);
                        }
                    }
                }
            }
        }
        for (_, _, _, lbl) in &to_hibernate {
            tabs::release_visible_tab_label(lbl);
            if let Some(wv) = app.get_webview(lbl) {
                let _ = wv.close();
            }
        }
        for (chrome_lbl, tab_ids) in per_chrome {
            let _ = app.emit_to(&chrome_lbl, "kuro-tabs-slept", TabsSleptPayload { tab_ids });
        }
    }

    downloads::hide_downloads_popup(&app);
    tabs::trim_rust_working_set();
    Ok(to_hibernate.len())
}

#[tauri::command]
fn get_live_memory_stats(state: State<AppState>) -> tabs::LiveMemoryStats {
    let (active_tabs, sleeping_tabs) = state
        .tabs
        .lock()
        .map(|mgr| {
            let mut active = 0usize;
            let mut sleeping = 0usize;
            for ws in mgr.windows.values() {
                for tab in ws.tabs.values() {
                    if tab.sleeping {
                        sleeping += 1;
                    } else {
                        active += 1;
                    }
                }
            }
            (active, sleeping)
        })
        .unwrap_or((0, 0));
    tabs::collect_live_memory_stats(active_tabs, sleeping_tabs)
}

#[tauri::command]
async fn capture_active_tab_screenshot(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> Result<tabs::ScreenshotResult, String> {
    let win_label = caller_window_label(&webview);
    let active_tab_label = {
        let mgr = state.tabs.lock().map_err(|_| "lock error")?;
        mgr.windows.get(&win_label).and_then(|ws| {
            ws.active_id.and_then(|id| {
                ws.tabs
                    .get(&id)
                    .filter(|t| t.url != "kuro://newtab")
                    .map(|t| t.label.clone())
            })
        })
    };

    let target_wv = active_tab_label
        .as_deref()
        .and_then(|lbl| app.get_webview(lbl))
        .unwrap_or(webview);

    let png_bytes = tabs::capture_webview_png(&target_wv).await?;
    let save_path = tabs::resolve_default_screenshot_path()?;
    let raw_str = save_path.to_string_lossy().to_string();
    let validated = hardening::validate_screenshot_path(&raw_str, false)?;

    let size_bytes = png_bytes.len() as u64;
    let write_path = validated.clone();
    tokio::task::spawn_blocking(move || std::fs::write(&write_path, &png_bytes))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("Не удалось сохранить скриншот: {}", e))?;

    let clean_path = validated
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();
    let filename = validated
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("kuro-screenshot.png")
        .to_string();

    Ok(tabs::ScreenshotResult {
        path: clean_path,
        filename,
        size_bytes,
    })
}

#[tauri::command]
async fn open_screenshot_file(path: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || downloads::open_screenshot_os(&path))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn toggle_reader_mode(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let win_label = caller_window_label(&webview);
    let active_tab = {
        let mgr = state.tabs.lock().map_err(|_| "lock error")?;
        mgr.windows.get(&win_label).and_then(|ws| {
            ws.active_id
                .and_then(|id| ws.tabs.get(&id))
                .map(|t| (t.label.clone(), t.url.clone()))
        })
    };

    let Some((label, url)) = active_tab else {
        return Err("Нет активной вкладки".into());
    };
    if url == "kuro://newtab" {
        return Err("Откройте веб-страницу для режима чтения".into());
    }
    let Some(wv) = app.get_webview(&label) else {
        return Err("Вкладка ещё не загружена".into());
    };
    tabs::toggle_webview_reader_mode(&wv).await
}

#[tauri::command]
fn set_auto_sleep_minutes(state: State<AppState>, minutes: u64) -> Result<(), String> {
    state.auto_sleep_minutes.store(minutes, Ordering::Relaxed);
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::set_setting(&conn, "auto_sleep_minutes", &minutes.to_string())
}

#[tauri::command]
async fn set_theme_preferences(
    app: AppHandle,
    state: State<'_, AppState>,
    mono_google: bool,
    force_dark_sites: bool,
) -> Result<(), String> {
    state.mono_google.store(mono_google, Ordering::Relaxed);
    state
        .force_dark_sites
        .store(force_dark_sites, Ordering::Relaxed);
    {
        let conn = state.db.lock().map_err(|_| "db lock error")?;
        storage::set_setting(&conn, "mono_google", if mono_google { "1" } else { "0" })?;
        storage::set_setting(
            &conn,
            "force_dark_sites",
            if force_dark_sites { "1" } else { "0" },
        )?;
    }

    let js = theme_inject::build_live_theme_toggle_js(mono_google, force_dark_sites);
    let tab_labels: Vec<String> = {
        let mgr = state.tabs.lock().map_err(|_| "lock error")?;
        mgr.windows
            .values()
            .flat_map(|ws| ws.tabs.values().map(|t| t.label.clone()))
            .collect()
    };
    for lbl in tab_labels {
        if let Some(wv) = app.get_webview(&lbl) {
            let _ = wv.eval(&js);
        }
    }
    Ok(())
}

#[tauri::command]
async fn set_overlay_state(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    drawer_open: bool,
    popover_open: bool,
    find_open: Option<bool>,
) -> Result<(), String> {
    let win_label = caller_window_label(&webview);
    let snap = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let ws = mgr.get_or_init_window(&win_label);
        ws.overlay.drawer_open = drawer_open;
        ws.overlay.popover_open = popover_open;
        if let Some(fo) = find_open {
            ws.overlay.find_open = fo;
        }
        ws.snapshot()
    };
    sync_window_layout(&app, &snap);
    Ok(())
}

#[tauri::command]
async fn focus_chrome(webview: Webview) -> Result<(), String> {
    webview.set_focus().map_err(|e| e.to_string())
}

/* ---------- Phase 4: Built-in AI Chat with Live Tab Context ---------- */

#[tauri::command]
fn get_ai_messages(state: State<AppState>) -> Vec<storage::AiMessage> {
    state
        .db
        .lock()
        .map(|conn| storage::list_ai_messages(&conn, 60))
        .unwrap_or_default()
}

#[tauri::command]
async fn extract_active_tab_context(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> Result<TabContext, String> {
    let win_label = caller_window_label(&webview);
    let meta = {
        let mgr = state.tabs.lock().map_err(|_| "lock error")?;
        mgr.windows.get(&win_label).and_then(|ws| {
            ws.active_id
                .and_then(|id| ws.tabs.get(&id))
                .map(|t| (t.label.clone(), t.url.clone(), t.title.clone()))
        })
    };

    let Some((label, url, title)) = meta else {
        return Err("Нет активной вкладки".into());
    };
    if url == "kuro://newtab" {
        return Err("Откройте веб-страницу, чтобы прикрепить её контекст".into());
    }
    let Some(wv) = app.get_webview(&label) else {
        return Ok(TabContext {
            url,
            title,
            text: String::new(),
        });
    };
    Ok(extract_webview_context(&wv, url, title).await)
}

#[tauri::command]
async fn send_ai_message(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    message: String,
    attach_tab: bool,
) -> Result<Vec<storage::AiMessage>, String> {
    let trimmed = message.trim().to_string();
    if trimmed.is_empty() {
        return Err("Введите сообщение".into());
    }
    hardening::validate_text_bounds(&trimmed, 32_768, "Сообщение AI")?;

    let page_ctx = if attach_tab {
        extract_active_tab_context(app.clone(), webview.clone(), state.clone())
            .await
            .ok()
    } else {
        None
    };

    let attached_url = page_ctx
        .as_ref()
        .map(|c| c.url.clone())
        .unwrap_or_default();

    let history = {
        let conn = state.db.lock().map_err(|_| "db lock error")?;
        storage::list_ai_messages(&conn, 20)
    };

    let (_, ai_cfg) = downloads::read_security_settings(&app);
    let reply = state
        .ai_chat
        .send_chat(&ai_cfg, &history, &trimmed, page_ctx.as_ref())
        .await?;

    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::add_ai_message(&conn, "user", &trimmed, &attached_url)?;
    storage::add_ai_message(&conn, "assistant", &reply, "")?;
    Ok(storage::list_ai_messages(&conn, 60))
}

#[tauri::command]
fn clear_ai_chat(state: State<AppState>) -> Result<Vec<storage::AiMessage>, String> {
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::clear_ai_messages(&conn)?;
    Ok(vec![])
}

/* ---------- Phase 4: Proxy / VPN Profile Switcher ---------- */

#[tauri::command]
fn get_proxy_profiles(
    webview: Webview,
    state: State<AppState>,
) -> Result<Vec<storage::ProxyProfile>, String> {
    ensure_chrome_caller(&webview)?;
    let mut list = state
        .db
        .lock()
        .map(|conn| storage::list_proxy_profiles(&conn))
        .unwrap_or_default();
    for p in &mut list {
        p.password = state.vault.decrypt_secret(&p.password);
    }
    Ok(list)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn add_proxy_profile(
    webview: Webview,
    state: State<AppState>,
    name: String,
    scheme: String,
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    bypass_list: Option<String>,
) -> Result<Vec<storage::ProxyProfile>, String> {
    ensure_chrome_caller(&webview)?;
    hardening::validate_text_bounds(&name, 120, "Название профиля")?;
    let clean_host = hardening::validate_proxy_host(&host)?;
    let enc_pass = state
        .vault
        .encrypt_secret(password.as_deref().unwrap_or(""))?;
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    let mut list = storage::add_proxy_profile(
        &conn,
        &name,
        &scheme,
        &clean_host,
        port,
        username.as_deref().unwrap_or(""),
        &enc_pass,
        bypass_list.as_deref().unwrap_or("localhost;127.0.0.1"),
    )?;
    storage::log_security_event(
        &conn,
        "info",
        "network",
        &format!("Добавлен профиль прокси {} ({}:{}) — не активирован автоматически", name, clean_host, port),
    );
    for p in &mut list {
        p.password = state.vault.decrypt_secret(&p.password);
    }
    Ok(list)
}

#[tauri::command]
fn delete_proxy_profile(
    webview: Webview,
    state: State<AppState>,
    id: i64,
) -> Result<Vec<storage::ProxyProfile>, String> {
    ensure_chrome_caller(&webview)?;
    {
        if let Ok(mut active) = state.active_proxy.lock() {
            if active.as_ref().is_some_and(|p| p.id == id) {
                *active = None;
                if let Ok(mut k) = state.active_tunnel_kind.lock() {
                    *k = "direct".to_string();
                }
            }
        }
    }
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    let mut list = storage::delete_proxy_profile(&conn, id)?;
    for p in &mut list {
        p.password = state.vault.decrypt_secret(&p.password);
    }
    Ok(list)
}

/// Helper to apply active proxy profile to live WebView2 tabs cleanly without browser restart.
async fn apply_network_tunnel_to_tabs(
    app: &AppHandle,
    win_label: &str,
    state: &AppState,
    active_prof: Option<storage::ProxyProfile>,
    tunnel_kind: &str,
) -> Result<(), String> {
    if let Ok(mut guard) = state.active_proxy.lock() {
        *guard = active_prof;
    }
    if let Ok(mut k) = state.active_tunnel_kind.lock() {
        *k = tunnel_kind.to_string();
    }

    let (labels_to_close, reopen_active, slept_per_chrome) = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let mut close_all = Vec::new();
        let mut reopen = None;
        let mut per_chrome: HashMap<String, Vec<u32>> = HashMap::new();
        for (wl, ws) in mgr.windows.iter_mut() {
            let active_id = ws.active_id;
            let chrome_lbl = ws.chrome_label.clone();
            let mut active_reopen_meta = None;
            for (id, tab) in ws.tabs.iter_mut() {
                if tab.url != "kuro://newtab" {
                    close_all.push(tab.label.clone());
                    tab.soft_suspended = false;
                    if Some(*id) == active_id && wl == win_label {
                        active_reopen_meta =
                            Some((*id, tab.label.clone(), tab.url.clone(), tab.zoom));
                    } else if !tab.sleeping {
                        tab.sleeping = true;
                        per_chrome.entry(chrome_lbl.clone()).or_default().push(*id);
                    }
                }
            }
            if let Some((tab_id, label, url, zoom)) = active_reopen_meta {
                reopen = Some((ws.snapshot(), ws.is_incognito, tab_id, label, url, zoom));
            }
        }
        (close_all, reopen, per_chrome)
    };

    for lbl in labels_to_close {
        tabs::release_visible_tab_label(&lbl);
        if let Some(wv) = app.get_webview(&lbl) {
            let _ = wv.close();
        }
    }

    for (chrome_lbl, tab_ids) in slept_per_chrome {
        if !tab_ids.is_empty() {
            let _ = app.emit_to(&chrome_lbl, "kuro-tabs-slept", TabsSleptPayload { tab_ids });
        }
    }

    if let Some((snap, is_incognito, tab_id, label, url, zoom)) = reopen_active {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = open_or_navigate_site(app, &snap, is_incognito, tab_id, &label, &url, zoom, true);
    }
    Ok(())
}

/// Activates a proxy profile (or `None` for Direct connection), applies it at the WebView2
/// environment level, hibernates background tabs so they recreate on the new proxy, and
/// live-recreates the active site tab without requiring a browser restart.
#[tauri::command]
async fn activate_proxy_profile(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    profile_id: Option<i64>,
) -> Result<Vec<storage::ProxyProfile>, String> {
    ensure_chrome_caller(&webview)?;
    let (mut active_prof, mut all_profiles) = {
        let mut conn = state.db.lock().map_err(|_| "db lock error")?;
        let act = storage::set_active_proxy_profile(&mut conn, profile_id)?;
        let list = storage::list_proxy_profiles(&conn);
        if let Some(ref p) = act {
            storage::log_security_event(
                &conn,
                "info",
                "network",
                &format!("Вручную активирован туннель: {} ({}://{}:{})", p.name, p.scheme, p.host, p.port),
            );
        } else {
            storage::log_security_event(&conn, "info", "network", "Переключено на прямое соединение");
        }
        (act, list)
    };

    if let Some(ref mut p) = active_prof {
        p.password = state.vault.decrypt_secret(&p.password);
    }
    for p in &mut all_profiles {
        p.password = state.vault.decrypt_secret(&p.password);
    }

    let kind = match active_prof.as_ref() {
        Some(p) if p.name.to_lowercase().contains("vpn") => "vpn",
        Some(_) => "proxy",
        None => "direct",
    };

    let win_label = caller_window_label(&webview);
    apply_network_tunnel_to_tabs(&app, &win_label, &state, active_prof, kind).await?;
    Ok(all_profiles)
}

#[tauri::command]
async fn fetch_free_proxies() -> Result<Vec<proxy::FreeNetworkNode>, String> {
    proxy::fetch_free_proxies().await
}

#[tauri::command]
async fn fetch_free_vpn_directory() -> Result<proxy::FreeVpnDirectory, String> {
    proxy::fetch_free_vpn_directory().await
}

/// Connects to a user-selected free Proxy or free VPN node ON DEMAND (never called automatically).
#[tauri::command]
async fn connect_free_node(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    name: String,
    kind: String,
    scheme: String,
    host: String,
    port: u16,
) -> Result<Vec<storage::ProxyProfile>, String> {
    ensure_chrome_caller(&webview)?;
    hardening::validate_text_bounds(&name, 120, "Название узла")?;
    let clean_host = hardening::validate_proxy_host(&host)?;
    let tunnel_kind = if kind == "vpn" { "vpn" } else { "proxy" };

    // When user enables VPN, ensure Privacy Shield (WebRTC leak guard) is active too
    if tunnel_kind == "vpn" {
        state.privacy_shield.store(true, Ordering::Relaxed);
    }

    let (active_prof, mut all_profiles) = {
        let mut conn = state.db.lock().map_err(|_| "db lock error")?;
        let existing_id = storage::list_proxy_profiles(&conn)
            .into_iter()
            .find(|p| p.host == clean_host && p.port == port && p.scheme == scheme)
            .map(|p| p.id);

        let target_id = if let Some(id) = existing_id {
            id
        } else {
            let list = storage::add_proxy_profile(
                &conn,
                &name,
                &scheme,
                &clean_host,
                port,
                "",
                "",
                "localhost;127.0.0.1",
            )?;
            list.last()
                .map(|p| p.id)
                .ok_or_else(|| "Не удалось сохранить узел".to_string())?
        };

        let act = storage::set_active_proxy_profile(&mut conn, Some(target_id))?;
        storage::log_security_event(
            &conn,
            "info",
            "network",
            &format!(
                "Вручную подключён {} узел: {} ({}://{}:{})",
                tunnel_kind.to_uppercase(),
                name,
                scheme,
                clean_host,
                port
            ),
        );
        let list = storage::list_proxy_profiles(&conn);
        (act, list)
    };

    for p in &mut all_profiles {
        p.password = state.vault.decrypt_secret(&p.password);
    }

    let win_label = caller_window_label(&webview);
    apply_network_tunnel_to_tabs(&app, &win_label, &state, active_prof, tunnel_kind).await?;
    Ok(all_profiles)
}

#[tauri::command]
async fn disconnect_network_tunnel(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> Result<Vec<storage::ProxyProfile>, String> {
    activate_proxy_profile(app, webview, state, None).await
}

#[tauri::command]
fn get_network_tunnel_state(state: State<AppState>) -> serde_json::Value {
    let kind = state
        .active_tunnel_kind
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "direct".into());
    let active = state.active_proxy.lock().ok().and_then(|g| g.clone());
    serde_json::json!({
        "kind": kind,
        "active": active.map(|p| serde_json::json!({
            "id": p.id,
            "name": p.name,
            "scheme": p.scheme,
            "host": p.host,
            "port": p.port
        }))
    })
}

#[tauri::command]
fn download_vpngate_ovpn(
    state: State<AppState>,
    country_short: String,
    ip: String,
    openvpn_b64: String,
) -> Result<String, String> {
    let path = proxy::save_vpngate_ovpn(&country_short, &ip, &openvpn_b64)?;
    if let Ok(conn) = state.db.lock() {
        storage::log_security_event(
            &conn,
            "info",
            "network",
            &format!("Сохранён профиль VPNGate OpenVPN: {}", path),
        );
    }
    Ok(path)
}

#[tauri::command]
async fn test_proxy_profile(
    state: State<'_, AppState>,
    profile_id: Option<i64>,
) -> Result<proxy::ProxyTestResult, String> {
    let prof = match profile_id {
        Some(id) => state
            .db
            .lock()
            .map_err(|_| "db lock error")?
            .find_proxy_by_id(id)
            .map(|mut p| {
                p.password = state.vault.decrypt_secret(&p.password);
                p
            }),
        None => None,
    };
    Ok(proxy::test_proxy(prof.as_ref()).await)
}

trait ProxyLookupExt {
    fn find_proxy_by_id(&self, id: i64) -> Option<storage::ProxyProfile>;
}

impl ProxyLookupExt for Connection {
    fn find_proxy_by_id(&self, id: i64) -> Option<storage::ProxyProfile> {
        storage::list_proxy_profiles(self)
            .into_iter()
            .find(|p| p.id == id)
    }
}

/* ---------- Phase 4: Encrypted Cloud Sync ---------- */

#[tauri::command]
async fn cloud_sync_now(
    webview: Webview,
    state: State<'_, AppState>,
    cfg: SyncConfig,
) -> Result<SyncResult, String> {
    ensure_chrome_caller(&webview)?;
    hardening::validate_http_endpoint(&cfg.endpoint, "Sync URL")?;
    let remote_opt = state.sync_client.pull_remote(&cfg).await?;

    let (merged_bm, merged_notes, merged_hist, local_merged) = {
        let mut conn = state.db.lock().map_err(|_| "db lock error")?;
        let (mb, mn, mh) = if let Some(remote) = remote_opt {
            storage::merge_sync_payload(&mut conn, &remote)?
        } else {
            (0, 0, 0)
        };
        let exported = storage::export_sync_payload(&conn);
        (mb, mn, mh, exported)
    };

    state.sync_client.push_remote(&cfg, &local_merged).await?;

    let synced_at = now_unix_secs();
    if let Ok(conn) = state.db.lock() {
        let _ = storage::set_setting(&conn, "sync_last_at", &synced_at.to_string());
    }

    Ok(SyncResult {
        ok: true,
        merged_bookmarks: merged_bm,
        merged_notes,
        merged_history: merged_hist,
        synced_at,
        message: format!(
            "Синхронизировано (AES-256-GCM) · новых: {} закладок, {} заметок, {} истории",
            merged_bm, merged_notes, merged_hist
        ),
    })
}

#[tauri::command]
fn export_encrypted_vault(
    webview: Webview,
    state: State<AppState>,
    passphrase: String,
) -> Result<String, String> {
    ensure_chrome_caller(&webview)?;
    let payload = {
        let conn = state.db.lock().map_err(|_| "db lock error")?;
        storage::export_sync_payload(&conn)
    };
    let vault = sync::encrypt_payload(&payload, &passphrase)?;
    serde_json::to_string_pretty(&vault).map_err(|e| e.to_string())
}

#[tauri::command]
fn import_encrypted_vault(
    webview: Webview,
    state: State<AppState>,
    vault_json: String,
    passphrase: String,
) -> Result<SyncResult, String> {
    ensure_chrome_caller(&webview)?;
    let vault: EncryptedVault = serde_json::from_str(vault_json.trim())
        .map_err(|_| "Некорректный JSON зашифрованного хранилища".to_string())?;
    let payload = sync::decrypt_payload(&vault, &passphrase)?;
    let mut conn = state.db.lock().map_err(|_| "db lock error")?;
    let (mb, mn, mh) = storage::merge_sync_payload(&mut conn, &payload)?;
    let synced_at = now_unix_secs();
    Ok(SyncResult {
        ok: true,
        merged_bookmarks: mb,
        merged_notes: mn,
        merged_history: mh,
        synced_at,
        message: format!(
            "Импорт завершён · добавлено: {} закладок, {} заметок, {} истории",
            mb, mn, mh
        ),
    })
}

/* ---------- Security Guard (Heuristics + VirusTotal v3 + AI) ---------- */

#[tauri::command]
fn check_url_risk(url: String) -> security::UrlRisk {
    security::quick_check_url(&url)
}

#[tauri::command]
async fn scan_url_vt(
    app: AppHandle,
    url: String,
    submit_if_missing: Option<bool>,
) -> Result<security::VtReport, String> {
    let (vt_key, ai_cfg) = downloads::read_security_settings(&app);
    let report = app
        .state::<AppState>()
        .security
        .scan_url(&url, &vt_key, &ai_cfg, submit_if_missing.unwrap_or(true))
        .await;
    Ok(report)
}

#[tauri::command]
fn get_vt_quota(state: State<AppState>) -> security::VtQuotaStatus {
    state.security.quota_status()
}

/* ---------- Native AdBlock (adblock-rust) ---------- */

#[tauri::command]
fn get_adblock_status(state: State<AppState>) -> AdblockStatus {
    state.adblock.status()
}

#[tauri::command]
fn set_adblock_enabled(
    app: AppHandle,
    state: State<AppState>,
    enabled: bool,
) -> Result<AdblockStatus, String> {
    state.adblock.set_enabled(enabled);
    if let Ok(conn) = state.db.lock() {
        let _ = storage::set_setting(&conn, "adblock_enabled", if enabled { "1" } else { "0" });
    }
    let js = format!(
        "if (window.__kuroSetAdblockActive) window.__kuroSetAdblockActive({});",
        if enabled { "true" } else { "false" }
    );
    if let Ok(mgr) = state.tabs.lock() {
        for ws in mgr.windows.values() {
            for tab in ws.tabs.values() {
                if tab.url.contains("youtube.com") || tab.url.contains("youtu.be") {
                    if let Some(wv) = app.get_webview(&tab.label) {
                        let _ = wv.eval(&js);
                    }
                }
            }
        }
    }
    Ok(state.adblock.status())
}

#[tauri::command]
fn toggle_adblock_whitelist(
    state: State<AppState>,
    domain: String,
) -> Result<(bool, AdblockStatus), String> {
    let (whitelisted, wl) = state.adblock.toggle_domain_whitelist(&domain);
    if let Ok(conn) = state.db.lock() {
        if let Ok(json) = serde_json::to_string(&wl) {
            let _ = storage::set_setting(&conn, "adblock_whitelist", &json);
        }
    }
    Ok((whitelisted, state.adblock.status()))
}

/* ---------- Download Manager ---------- */

#[tauri::command]
fn get_downloads(state: State<AppState>) -> Vec<storage::DownloadItem> {
    let mut items = state
        .db
        .lock()
        .map(|conn| storage::list_downloads(&conn, 60))
        .unwrap_or_default();
    for item in &mut items {
        downloads::attach_live_metrics(item);
    }
    items
}

#[tauri::command]
async fn cancel_download(app: AppHandle, id: i64) -> Result<(), String> {
    downloads::cancel_active_download(&app, id)
}

#[tauri::command]
async fn toggle_downloads_popup(app: AppHandle, webview: Webview) -> Result<bool, String> {
    let win_label = caller_window_label(&webview);
    downloads::toggle_downloads_popup(&app, &win_label)
}

#[tauri::command]
async fn show_downloads_popup(app: AppHandle, webview: Webview) -> Result<(), String> {
    let win_label = caller_window_label(&webview);
    downloads::show_downloads_popup(&app, &win_label, true)
}

#[tauri::command]
async fn hide_downloads_popup(app: AppHandle) -> Result<(), String> {
    downloads::hide_downloads_popup(&app);
    Ok(())
}

#[tauri::command]
async fn open_all_downloads_in_drawer(app: AppHandle) -> Result<(), String> {
    downloads::hide_downloads_popup(&app);
    if let Some(win) = app.get_window("main") {
        let _ = win.set_focus();
    }
    let _ = app.emit_to(
        "chrome",
        "kuro-shortcut",
        serde_json::json!({ "action": "downloads-drawer" }),
    );
    Ok(())
}

#[tauri::command]
async fn show_in_folder(path: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || downloads::show_in_folder(&path))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn open_downloaded_file(
    state: State<'_, AppState>,
    id: i64,
    force: Option<bool>,
) -> Result<(), String> {
    let _ = force;
    let file_path = {
        let conn = state.db.lock().map_err(|_| "db lock error")?;
        conn.get_download_or_err(id)?.path
    };

    // Never block or auto-delete downloaded files on warning: user decides whether to open.
    tokio::task::spawn_blocking(move || downloads::open_file_os(&file_path))
        .await
        .map_err(|e| e.to_string())?
}

trait DownloadLookupExt {
    fn get_download_or_err(&self, id: i64) -> Result<storage::DownloadItem, String>;
}

impl DownloadLookupExt for Connection {
    fn get_download_or_err(&self, id: i64) -> Result<storage::DownloadItem, String> {
        storage::get_download_by_id(self, id).ok_or_else(|| "Загрузка не найдена".to_string())
    }
}

#[tauri::command]
async fn delete_downloaded_file(
    state: State<'_, AppState>,
    id: i64,
) -> Result<Vec<storage::DownloadItem>, String> {
    let path_to_remove = {
        let conn = state.db.lock().map_err(|_| "db lock error")?;
        storage::get_download_by_id(&conn, id).map(|item| item.path)
    };
    if let Some(p) = path_to_remove.filter(|s| !s.is_empty()) {
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(safe_path) = hardening::validate_download_path(&p, true) {
                let _ = std::fs::remove_file(safe_path);
            }
        })
        .await;
    }
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::delete_download_record(&conn, id)?;
    Ok(storage::list_downloads(&conn, 60))
}

#[tauri::command]
fn rescan_download(app: AppHandle, state: State<AppState>, id: i64) -> Result<(), String> {
    let item = state
        .db
        .lock()
        .map_err(|_| "db lock error")?
        .get_download_or_err(id)?;
    if item.state != "completed" {
        return Err("Дождитесь завершения загрузки перед проверкой".into());
    }
    downloads::spawn_download_security_scan(app, item.id, item.filename, item.path);
    Ok(())
}

#[tauri::command]
fn clear_downloads(state: State<AppState>) -> Result<Vec<storage::DownloadItem>, String> {
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::clear_completed_downloads(&conn)?;
    Ok(storage::list_downloads(&conn, 60))
}

/* ---------- Page Actions (Nav, Zoom, Find, DevTools) ---------- */

#[tauri::command]
async fn tab_eval(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    action: String,
) -> Result<(), String> {
    let win_label = caller_window_label(&webview);
    let active_label = {
        let mgr = state.tabs.lock().map_err(|_| "lock error")?;
        mgr.windows
            .get(&win_label)
            .and_then(|ws| ws.active_id.map(|id| tab_webview_label(&win_label, id)))
    };

    let Some(label) = active_label else {
        if action == "devtools" {
            webview.open_devtools();
        }
        return Ok(());
    };

    if let Some(wv) = app.get_webview(&label) {
        match action.as_str() {
            "back" | "forward" | "reload" => native_nav_action(&wv, &action)?,
            "reader-toggle" => {
                let _ = tabs::toggle_webview_reader_mode(&wv).await?;
            }
            "devtools" => {
                wv.open_devtools();
            }
            _ => {}
        }
    } else if action == "devtools" {
        webview.open_devtools();
    }
    Ok(())
}

#[tauri::command]
async fn tab_zoom(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    action: String,
) -> Result<f64, String> {
    let win_label = caller_window_label(&webview);
    let target = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let ws = mgr.get_or_init_window(&win_label);
        let Some(active_id) = ws.active_id else {
            return Ok(1.0);
        };
        let Some(tab) = ws.tabs.get_mut(&active_id) else {
            return Ok(1.0);
        };
        let next = match action.as_str() {
            "in" => (tab.zoom + 0.1).min(2.5),
            "out" => (tab.zoom - 0.1).max(0.5),
            "reset" => 1.0,
            _ => tab.zoom,
        };
        tab.zoom = (next * 10.0).round() / 10.0;
        (tab.label.clone(), tab.url.clone(), tab.zoom, ws.is_incognito)
    };

    if let Some(wv) = app.get_webview(&target.0) {
        wv.set_zoom(target.2).map_err(|e| e.to_string())?;
    }
    if !target.3 && target.1.starts_with("http") {
        if let Ok(conn) = state.db.lock() {
            let _ = storage::set_site_zoom(&conn, &target.1, target.2);
        }
    }
    Ok(target.2)
}

#[tauri::command]
fn get_site_zooms(state: State<AppState>) -> HashMap<String, f64> {
    state
        .db
        .lock()
        .map(|conn| storage::get_site_zooms(&conn))
        .unwrap_or_default()
}

#[tauri::command]
async fn set_site_zoom(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    domain: String,
    zoom: f64,
) -> Result<HashMap<String, f64>, String> {
    let win_label = caller_window_label(&webview);
    let clean_domain = storage::extract_domain_from_url(&domain)
        .ok_or_else(|| "Некорректный домен для сохранения масштаба".to_string())?;
    if !zoom.is_finite() {
        return Err("Некорректное значение масштаба".into());
    }
    let clamped = (zoom.clamp(0.5, 2.5) * 100.0).round() / 100.0;

    let updated = if is_incognito_window(&win_label) {
        state
            .db
            .lock()
            .map(|conn| storage::get_site_zooms(&conn))
            .unwrap_or_default()
    } else {
        let conn = state.db.lock().map_err(|_| "db lock error")?;
        storage::set_site_zoom(&conn, &clean_domain, clamped)?
    };

    let matching_labels: Vec<String> = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let mut labels = Vec::new();
        for ws in mgr.windows.values_mut() {
            for tab in ws.tabs.values_mut() {
                if storage::extract_domain_from_url(&tab.url).as_deref()
                    == Some(clean_domain.as_str())
                {
                    tab.zoom = clamped;
                    labels.push(tab.label.clone());
                }
            }
        }
        labels
    };

    for lbl in matching_labels {
        if let Some(wv) = app.get_webview(&lbl) {
            let _ = wv.set_zoom(clamped);
        }
    }

    Ok(updated)
}

#[tauri::command]
async fn tab_find(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    query: String,
    backwards: bool,
    reset: bool,
) -> Result<(), String> {
    let win_label = caller_window_label(&webview);
    let active_label = {
        let mgr = state.tabs.lock().map_err(|_| "lock error")?;
        mgr.windows
            .get(&win_label)
            .and_then(|ws| ws.active_id.map(|id| tab_webview_label(&win_label, id)))
    };

    let Some(label) = active_label else {
        return Ok(());
    };
    let Some(wv) = app.get_webview(&label) else {
        return Ok(());
    };

    if query.is_empty() {
        let _ = wv.eval("try { window.getSelection()?.removeAllRanges(); } catch (_) {}");
        return Ok(());
    }

    let q_json = serde_json::to_string(&query).map_err(|e| e.to_string())?;
    let js = if reset {
        format!(
            "(function(){{ try {{ const s = window.getSelection(); if (s) s.removeAllRanges(); window.find({}, false, {}, true, false, false, false); }} catch (_) {{}} }})();",
            q_json, backwards
        )
    } else {
        format!(
            "(function(){{ try {{ window.find({}, false, {}, true, false, false, false); }} catch (_) {{}} }})();",
            q_json, backwards
        )
    };
    wv.eval(&js).map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_devtools(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> Result<(), String> {
    tab_eval(app, webview, state, "devtools".to_string()).await
}

/* ---------- Session Persistence ---------- */

#[tauri::command]
fn load_session(webview: Webview, state: State<AppState>) -> storage::SavedSession {
    let win_label = caller_window_label(&webview);
    if is_incognito_window(&win_label) {
        return storage::SavedSession::default();
    }

    let (session, saved_zooms) = state
        .db
        .lock()
        .map(|conn| (storage::load_session(&conn), storage::get_site_zooms(&conn)))
        .unwrap_or_default();

    let now = now_unix_secs();
    if !session.tabs.is_empty() {
        if let Ok(mut mgr) = state.tabs.lock() {
            let ws = mgr.get_or_init_window(&win_label);
            ws.tabs.clear();
            ws.active_id = session.active_tab_id;
            for t in &session.tabs {
                let is_active = Some(t.id) == session.active_tab_id;
                let restored_zoom = storage::extract_domain_from_url(&t.url)
                    .and_then(|d| saved_zooms.get(&d).copied())
                    .unwrap_or(1.0);
                ws.tabs.insert(
                    t.id,
                    TabMeta {
                        id: t.id,
                        label: tab_webview_label(&win_label, t.id),
                        url: t.url.clone(),
                        title: t.title.clone(),
                        favicon: t.favicon.clone(),
                        pinned: t.pinned,
                        sleeping: !is_active && t.url != "kuro://newtab",
                        soft_suspended: false,
                        muted: false,
                        zoom: restored_zoom,
                        last_history_url: t.url.clone(),
                        last_active_at: now,
                    },
                );
            }
        }
    }

    session
}

#[tauri::command]
fn get_tab_groups(webview: Webview, state: State<AppState>) -> Vec<storage::TabGroup> {
    if is_incognito_window(&caller_window_label(&webview)) {
        return vec![];
    }
    state
        .db
        .lock()
        .map(|conn| storage::get_tab_groups(&conn))
        .unwrap_or_default()
}

#[tauri::command]
fn save_tab_groups(
    webview: Webview,
    state: State<AppState>,
    groups: Vec<storage::TabGroup>,
) -> Result<Vec<storage::TabGroup>, String> {
    if is_incognito_window(&caller_window_label(&webview)) {
        return Ok(groups);
    }
    for g in &groups {
        hardening::validate_text_bounds(&g.id, 64, "ID группы")?;
        hardening::validate_text_bounds(&g.name, 128, "Название группы")?;
        hardening::validate_text_bounds(&g.color, 32, "Цвет группы")?;
    }
    let mut conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::save_tab_groups(&mut conn, &groups)
}

#[tauri::command]
fn save_session(
    webview: Webview,
    state: State<AppState>,
    tabs: Vec<storage::SessionTab>,
    active_tab_id: u32,
) -> Result<(), String> {
    let win_label = caller_window_label(&webview);
    if is_incognito_window(&win_label) {
        return Ok(());
    }

    let saved_zooms = state
        .db
        .lock()
        .map(|conn| storage::get_site_zooms(&conn))
        .unwrap_or_default();
    let now = now_unix_secs();

    if let Ok(mut mgr) = state.tabs.lock() {
        let ws = mgr.get_or_init_window(&win_label);
        for t in &tabs {
            if let Some(meta) = ws.tabs.get_mut(&t.id) {
                meta.pinned = t.pinned;
                meta.title = t.title.clone();
                if !t.favicon.is_empty() {
                    meta.favicon = t.favicon.clone();
                }
            } else if hardening::validate_navigation_url(&t.url).is_ok() {
                // Upsert sleeping/imported tabs (e.g. from import_chrome_tabs) so switch_tab can wake them!
                let restored_zoom = storage::extract_domain_from_url(&t.url)
                    .and_then(|d| saved_zooms.get(&d).copied())
                    .unwrap_or(1.0);
                let is_active = t.id == active_tab_id;
                ws.tabs.insert(
                    t.id,
                    TabMeta {
                        id: t.id,
                        label: tab_webview_label(&win_label, t.id),
                        url: t.url.clone(),
                        title: t.title.clone(),
                        favicon: t.favicon.clone(),
                        pinned: t.pinned,
                        sleeping: !is_active && t.url != "kuro://newtab",
                        soft_suspended: false,
                        muted: false,
                        zoom: restored_zoom,
                        last_history_url: t.url.clone(),
                        last_active_at: now,
                    },
                );
            }
        }
    }

    let mut conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::save_session(&mut conn, &tabs, active_tab_id)
}

/* ---------- Bookmarks, History, Notes, Settings ---------- */

#[tauri::command]
fn get_history(webview: Webview, state: State<AppState>) -> Vec<storage::HistoryItem> {
    if is_incognito_window(&caller_window_label(&webview)) {
        return vec![];
    }
    state
        .db
        .lock()
        .map(|conn| storage::recent_history(&conn, 80))
        .unwrap_or_default()
}

#[tauri::command]
fn clear_history(state: State<AppState>) -> Result<(), String> {
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::clear_history(&conn)
}

#[tauri::command]
fn get_bookmarks(state: State<AppState>) -> Vec<storage::BookmarkItem> {
    state
        .db
        .lock()
        .map(|conn| storage::list_bookmarks(&conn))
        .unwrap_or_default()
}

#[tauri::command]
fn add_bookmark(
    state: State<AppState>,
    url: String,
    title: String,
    favicon: String,
) -> Result<Vec<storage::BookmarkItem>, String> {
    hardening::validate_navigation_url(&url)?;
    hardening::validate_text_bounds(&title, 512, "Заголовок закладки")?;
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::upsert_bookmark(&conn, &url, &title, &favicon)?;
    Ok(storage::list_bookmarks(&conn))
}

#[tauri::command]
fn remove_bookmark(
    state: State<AppState>,
    url: String,
) -> Result<Vec<storage::BookmarkItem>, String> {
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::remove_bookmark(&conn, &url)?;
    Ok(storage::list_bookmarks(&conn))
}

#[tauri::command]
fn get_notes(state: State<AppState>) -> Vec<storage::NoteItem> {
    state
        .db
        .lock()
        .map(|conn| storage::list_notes(&conn))
        .unwrap_or_default()
}

#[tauri::command]
fn add_note(state: State<AppState>, text: String) -> Result<Vec<storage::NoteItem>, String> {
    hardening::validate_text_bounds(&text, 16_384, "Заметка")?;
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::add_note(&conn, &text)?;
    Ok(storage::list_notes(&conn))
}

#[tauri::command]
fn delete_note(state: State<AppState>, id: i64) -> Result<Vec<storage::NoteItem>, String> {
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::delete_note(&conn, id)?;
    Ok(storage::list_notes(&conn))
}

#[tauri::command]
fn get_settings(webview: Webview, state: State<AppState>) -> Result<HashMap<String, String>, String> {
    ensure_chrome_caller(&webview)?;
    let mut map = state
        .db
        .lock()
        .map(|conn| storage::get_all_settings(&conn))
        .unwrap_or_default();
    for (k, v) in map.iter_mut() {
        if crypto_vault::is_sensitive_setting_key(k) {
            *v = state.vault.decrypt_secret(v);
        }
    }
    Ok(map)
}

#[tauri::command]
fn set_setting(
    webview: Webview,
    state: State<AppState>,
    key: String,
    value: String,
) -> Result<(), String> {
    ensure_chrome_caller(&webview)?;
    hardening::validate_text_bounds(&key, 128, "Ключ настройки")?;
    hardening::validate_text_bounds(&value, 65_536, "Значение настройки")?;
    if key == "auto_sleep_minutes" {
        if let Ok(mins) = value.parse::<u64>() {
            state.auto_sleep_minutes.store(mins, Ordering::Relaxed);
        }
    } else if key == "https_only" {
        state.https_only.store(value != "0", Ordering::Relaxed);
    } else if key == "privacy_shield" {
        state.privacy_shield.store(value != "0", Ordering::Relaxed);
    } else if key == "lockdown_mode" {
        state.lockdown_mode.store(value == "1", Ordering::Relaxed);
    } else if key == "ai_base_url" && !value.trim().is_empty() {
        hardening::validate_http_endpoint(&value, "AI Base URL")?;
    } else if key == "sync_url" && !value.trim().is_empty() {
        hardening::validate_http_endpoint(&value, "Sync URL")?;
    }

    let stored_val = if crypto_vault::is_sensitive_setting_key(&key) {
        state.vault.encrypt_secret(&value)?
    } else {
        value
    };
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::set_setting(&conn, &key, &stored_val)
}

/* ---------- Absolute Security Shield & Secret Admin Console ---------- */

#[tauri::command]
fn get_security_posture(state: State<AppState>) -> serde_json::Value {
    let stats = state
        .db
        .lock()
        .map(|c| storage::get_db_stats(&c))
        .unwrap_or_default();
    let tunnel = state
        .active_tunnel_kind
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "direct".into());
    serde_json::json!({
        "cipher": state.vault.cipher_label(),
        "dpapi_backed": state.vault.is_dpapi_backed(),
        "csp_enabled": true,
        "https_only": state.https_only.load(Ordering::Relaxed),
        "privacy_shield": state.privacy_shield.load(Ordering::Relaxed),
        "lockdown_mode": state.lockdown_mode.load(Ordering::Relaxed),
        "encrypted_secrets": stats.encrypted_secrets_count,
        "binary_sha256_short": state.binary_sha256.chars().take(16).collect::<String>(),
        "tunnel_kind": tunnel
    })
}

#[tauri::command]
fn set_security_shield_prefs(
    webview: Webview,
    state: State<AppState>,
    https_only: bool,
    privacy_shield: bool,
    lockdown_mode: bool,
) -> Result<(), String> {
    ensure_chrome_caller(&webview)?;
    state.https_only.store(https_only, Ordering::Relaxed);
    state.privacy_shield.store(privacy_shield, Ordering::Relaxed);
    state.lockdown_mode.store(lockdown_mode, Ordering::Relaxed);
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::set_setting(&conn, "https_only", if https_only { "1" } else { "0" })?;
    storage::set_setting(
        &conn,
        "privacy_shield",
        if privacy_shield { "1" } else { "0" },
    )?;
    storage::set_setting(
        &conn,
        "lockdown_mode",
        if lockdown_mode { "1" } else { "0" },
    )?;
    storage::log_security_event(
        &conn,
        "info",
        "firewall",
        &format!(
            "Обновлены параметры защиты: HTTPS-Only={}, PrivacyShield={}, Lockdown={}",
            https_only, privacy_shield, lockdown_mode
        ),
    );
    Ok(())
}

#[tauri::command]
fn admin_login(
    webview: Webview,
    state: State<AppState>,
    username: String,
    password: String,
) -> crypto_vault::AdminLoginResult {
    if ensure_chrome_caller(&webview).is_err() {
        return crypto_vault::AdminLoginResult {
            ok: false,
            token: String::new(),
            ttl_secs: 0,
            message: "Вход администратора запрещён из этого окна".into(),
            locked_secs: 0,
        };
    }
    let res = state.admin_auth.login(&username, &password);
    if let Ok(conn) = state.db.lock() {
        if res.ok {
            storage::log_security_event(
                &conn,
                "info",
                "admin",
                "Успешный вход в админ-панель Kuro (PBKDF2-SHA256 + токен 256-бит)",
            );
        } else {
            storage::log_security_event(
                &conn,
                if res.locked_secs > 0 { "critical" } else { "warn" },
                "admin",
                &format!("Неудачная попытка входа в админ-панель: {}", res.message),
            );
        }
    }
    res
}

#[tauri::command]
fn admin_logout(webview: Webview, state: State<AppState>, token: String) {
    if ensure_chrome_caller(&webview).is_err() {
        return;
    }
    state.admin_auth.logout(&token);
    if let Ok(conn) = state.db.lock() {
        storage::log_security_event(&conn, "info", "admin", "Завершена сессия администратора Kuro");
    }
}

#[tauri::command]
fn admin_get_dashboard(
    webview: Webview,
    state: State<AppState>,
    token: String,
) -> Result<serde_json::Value, String> {
    ensure_chrome_caller(&webview)?;
    state.admin_auth.verify(&token)?;

    let (stats, events) = {
        let conn = state.db.lock().map_err(|_| "db lock error")?;
        (
            storage::get_db_stats(&conn),
            storage::list_security_events(&conn, 80),
        )
    };
    let (windows_count, tabs_count, sleeping_count) = state
        .tabs
        .lock()
        .map(|mgr| {
            let wc = mgr.windows.len();
            let tc: usize = mgr.windows.values().map(|w| w.tabs.len()).sum();
            let sc: usize = mgr
                .windows
                .values()
                .flat_map(|w| w.tabs.values())
                .filter(|t| t.sleeping)
                .count();
            (wc, tc, sc)
        })
        .unwrap_or((1, 1, 0));

    let db_path = state.app_data_dir.join("kuro.db");
    let db_size_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let tunnel_kind = state
        .active_tunnel_kind
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "direct".into());
    let active_proxy_label = state
        .active_proxy
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|p| format!("{} ({}://{}:{})", p.name, p.scheme, p.host, p.port)))
        .unwrap_or_else(|| "Прямое соединение".into());

    Ok(serde_json::json!({
        "binary_sha256": state.binary_sha256,
        "binary_size_bytes": state.binary_size,
        "db_size_bytes": db_size_bytes,
        "cipher": state.vault.cipher_label(),
        "dpapi_backed": state.vault.is_dpapi_backed(),
        "csp_enabled": true,
        "https_only": state.https_only.load(Ordering::Relaxed),
        "privacy_shield": state.privacy_shield.load(Ordering::Relaxed),
        "lockdown_mode": state.lockdown_mode.load(Ordering::Relaxed),
        "adblock_enabled": state.adblock.is_enabled(),
        "adblock_blocked": state.adblock.blocked_total(),
        "windows_count": windows_count,
        "tabs_count": tabs_count,
        "sleeping_tabs": sleeping_count,
        "tunnel_kind": tunnel_kind,
        "active_proxy_label": active_proxy_label,
        "stats": stats,
        "events": events
    }))
}

#[tauri::command]
fn admin_clear_security_logs(
    webview: Webview,
    state: State<AppState>,
    token: String,
) -> Result<(), String> {
    ensure_chrome_caller(&webview)?;
    state.admin_auth.verify(&token)?;
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::clear_security_events(&conn)?;
    storage::log_security_event(&conn, "info", "admin", "Журнал безопасности очищен администратором");
    Ok(())
}

#[tauri::command]
fn admin_rotate_vault_key(
    webview: Webview,
    state: State<AppState>,
    token: String,
) -> Result<usize, String> {
    ensure_chrome_caller(&webview)?;
    state.admin_auth.verify(&token)?;
    let mut conn = state.db.lock().map_err(|_| "db lock error")?;
    let count = state.vault.rotate_master_key(&mut conn)?;
    storage::log_security_event(
        &conn,
        "info",
        "vault",
        &format!(
            "Выполнена ротация мастер-ключа AES-256-GCM + DPAPI · перешифровано секретов: {}",
            count
        ),
    );
    Ok(count)
}

#[tauri::command]
fn admin_set_lockdown(
    webview: Webview,
    state: State<AppState>,
    token: String,
    enabled: bool,
) -> Result<bool, String> {
    ensure_chrome_caller(&webview)?;
    state.admin_auth.verify(&token)?;
    state.lockdown_mode.store(enabled, Ordering::Relaxed);
    if enabled {
        state.https_only.store(true, Ordering::Relaxed);
        state.privacy_shield.store(true, Ordering::Relaxed);
        state.adblock.set_enabled(true);
    }
    let conn = state.db.lock().map_err(|_| "db lock error")?;
    storage::set_setting(&conn, "lockdown_mode", if enabled { "1" } else { "0" })?;
    if enabled {
        storage::set_setting(&conn, "https_only", "1")?;
        storage::set_setting(&conn, "privacy_shield", "1")?;
        storage::set_setting(&conn, "adblock_enabled", "1")?;
    }
    storage::log_security_event(
        &conn,
        if enabled { "warn" } else { "info" },
        "firewall",
        if enabled {
            "Активирован режим Lockdown (Абсолютная защита)"
        } else {
            "Режим Lockdown выключен администратором"
        },
    );
    Ok(enabled)
}

#[tauri::command]
fn admin_open_chrome_devtools(
    webview: Webview,
    state: State<AppState>,
    token: String,
) -> Result<(), String> {
    ensure_chrome_caller(&webview)?;
    state.admin_auth.verify(&token)?;
    webview.open_devtools();
    if let Ok(conn) = state.db.lock() {
        storage::log_security_event(&conn, "info", "admin", "Открыт DevTools оболочки Kuro (Admin)");
    }
    Ok(())
}

#[tauri::command]
async fn admin_panic_wipe(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    token: String,
) -> Result<(), String> {
    ensure_chrome_caller(&webview)?;
    state.admin_auth.verify(&token)?;

    let labels: Vec<String> = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let mut out = Vec::new();
        for ws in mgr.windows.values_mut() {
            for tab in ws.tabs.values() {
                if tab.url != "kuro://newtab" {
                    out.push(tab.label.clone());
                }
            }
            ws.tabs.clear();
            ws.active_id = None;
        }
        out
    };
    for lbl in labels {
        tabs::release_visible_tab_label(&lbl);
        if let Some(wv) = app.get_webview(&lbl) {
            let _ = wv.close();
        }
    }

    if let Ok(mut ap) = state.active_proxy.lock() {
        *ap = None;
    }
    if let Ok(mut tk) = state.active_tunnel_kind.lock() {
        *tk = "direct".to_string();
    }

    {
        let mut conn = state.db.lock().map_err(|_| "db lock error")?;
        storage::panic_wipe_user_data(&mut conn)?;
        storage::log_security_event(
            &conn,
            "critical",
            "admin",
            "Выполнена экстренная очистка (Panic Wipe): история, чат AI, сессия и загрузки удалены",
        );
    }
    Ok(())
}

/* ---------- Window Controls & Incognito Window ---------- */

fn notify_tabs_minimized(app: &AppHandle, win_label: &str, minimized: bool) {
    let (chrome_lbl, active_lbl, labels): (Option<String>, Option<String>, Vec<String>) = app
        .state::<AppState>()
        .tabs
        .lock()
        .ok()
        .and_then(|mgr| {
            mgr.windows.get(win_label).map(|ws| {
                let act = ws
                    .active_id
                    .and_then(|id| ws.tabs.get(&id).map(|t| t.label.clone()));
                (
                    Some(ws.chrome_label.clone()),
                    act,
                    ws.tabs.values().map(|t| t.label.clone()).collect(),
                )
            })
        })
        .unwrap_or((None, None, Vec::new()));
    let js = format!(
        "if (window.__kuroSetMinimized) window.__kuroSetMinimized({});",
        if minimized { "true" } else { "false" }
    );
    for lbl in &labels {
        if let Some(wv) = app.get_webview(lbl) {
            let _ = wv.eval(&js);
            if minimized {
                if active_lbl.as_deref() != Some(lbl.as_str()) {
                    tabs::native_suspend_if_silent(&wv);
                } else {
                    tabs::native_set_memory_low(&wv, true);
                }
            } else if active_lbl.as_deref() == Some(lbl.as_str()) {
                tabs::native_resume_and_normal(&wv);
            }
        }
    }
    if let Some(cl) = chrome_lbl {
        if let Some(cwv) = app.get_webview(&cl) {
            tabs::native_set_memory_low(&cwv, minimized);
        }
    }
    if minimized {
        tabs::trim_rust_working_set();
    }
}

#[cfg(windows)]
fn tear_off_maximized_and_drag(win: &tauri::Window) {
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetCursorPos(lp_point: *mut Point) -> i32;
    }

    let mut pt = Point { x: 400, y: 20 };
    unsafe {
        GetCursorPos(&mut pt);
    }
    let max_pos = win.outer_position().unwrap_or(tauri::PhysicalPosition::new(0, 0));
    let max_w = win
        .outer_size()
        .map(|s| s.width.max(400) as f64)
        .unwrap_or(1920.0);
    let ratio = (((pt.x - max_pos.x) as f64) / max_w).clamp(0.12, 0.88);

    let _ = win.unmaximize();
    let rest_w = win
        .outer_size()
        .map(|s| s.width.max(600) as f64)
        .unwrap_or(1280.0);
    let scale = win.scale_factor().unwrap_or(1.0);
    let grab_y = (22.0 * scale).round() as i32;
    let new_x = pt.x - (rest_w * ratio).round() as i32;
    let new_y = (pt.y - grab_y).max(0);
    let _ = win.set_position(tauri::PhysicalPosition::new(new_x, new_y));
    let _ = win.start_dragging();
}

#[tauri::command]
async fn win_control(app: AppHandle, webview: Webview, action: String) {
    let win = webview.window();
    let win_label = win.label().to_string();
    match action.as_str() {
        "drag" => {
            let _ = win.start_dragging();
        }
        "tear_off_drag" => {
            #[cfg(windows)]
            {
                if win.is_maximized().unwrap_or(false) {
                    tear_off_maximized_and_drag(&win);
                } else {
                    let _ = win.start_dragging();
                }
            }
            #[cfg(not(windows))]
            {
                let _ = win.unmaximize();
                let _ = win.start_dragging();
            }
        }
        "minimize" => {
            notify_tabs_minimized(&app, &win_label, true);
            let _ = win.minimize();
        }
        "maximize" => {
            if win.is_maximized().unwrap_or(false) {
                let _ = win.unmaximize();
            } else {
                let _ = win.maximize();
            }
        }
        "close" => {
            let _ = win.close();
        }
        _ => {}
    }
}

fn compute_window_frame_inset(win: &tauri::Window) -> (bool, f64) {
    if win.is_fullscreen().unwrap_or(false) {
        return (false, 0.0);
    }
    let is_max = win.is_maximized().unwrap_or(false);
    if !is_max {
        return (false, 0.0);
    }
    let scale = win.scale_factor().unwrap_or(1.0);
    let overhang = win
        .outer_position()
        .map(|p| ((-p.y).max(-p.x).max(0) as f64) / scale)
        .unwrap_or(8.0);
    // On Windows borderless maximized windows, invisible frame extends ~8 logical px off-screen
    (true, if overhang >= 2.0 { overhang.clamp(6.0, 14.0) } else { 8.0 })
}

#[tauri::command]
async fn get_window_frame_state(webview: Webview) -> serde_json::Value {
    let (is_max, inset) = compute_window_frame_inset(&webview.window());
    serde_json::json!({ "maximized": is_max, "inset": inset })
}

#[tauri::command]
fn get_default_browser_status() -> serde_json::Value {
    serde_json::json!({
        "is_default": default_browser::is_default_browser()
    })
}

#[tauri::command]
fn set_as_default_browser(state: State<AppState>) -> Result<bool, String> {
    default_browser::open_default_browser_settings()?;
    if let Ok(conn) = state.db.lock() {
        storage::log_security_event(
            &conn,
            "info",
            "admin",
            "Открыты системные настройки Windows для назначения Kuro браузером по умолчанию",
        );
    }
    Ok(default_browser::is_default_browser())
}

#[tauri::command]
fn take_launch_url(state: State<AppState>) -> Option<String> {
    state.launch_url.lock().ok().and_then(|mut g| g.take())
}

#[tauri::command]
async fn import_chrome_tabs(
    webview: Webview,
    state: State<'_, AppState>,
) -> Result<Vec<chrome_import::ImportedChromeTab>, String> {
    ensure_chrome_caller(&webview)?;
    let tabs = tokio::task::spawn_blocking(chrome_import::read_local_chrome_tabs)
        .await
        .map_err(|e| e.to_string())??;
    if let Ok(conn) = state.db.lock() {
        storage::log_security_event(
            &conn,
            "info",
            "admin",
            &format!("Импортировано вкладок из Google Chrome: {}", tabs.len()),
        );
    }
    Ok(tabs)
}

/* ---------- Custom Media Wallpapers (Photo / GIF / MP4 / WebM) & Auto-Updater ---------- */

#[tauri::command]
async fn pick_custom_wallpaper(
    webview: Webview,
    state: State<'_, AppState>,
) -> Result<Option<media_store::CustomMediaItem>, String> {
    ensure_chrome_caller(&webview)?;
    let dir = state.app_data_dir.clone();
    media_store::pick_and_import_wallpaper(dir).await
}

#[tauri::command]
async fn delete_custom_wallpaper_file(
    webview: Webview,
    state: State<'_, AppState>,
    filename: String,
) -> Result<(), String> {
    ensure_chrome_caller(&webview)?;
    let dir = state.app_data_dir.clone();
    tokio::task::spawn_blocking(move || media_store::delete_custom_wallpaper(&dir, &filename))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_app_version() -> String {
    updater::CURRENT_VERSION.to_string()
}

#[tauri::command]
async fn check_browser_updates(
    webview: Webview,
    state: State<'_, AppState>,
    custom_source: Option<String>,
) -> Result<updater::UpdateCheckResult, String> {
    ensure_chrome_caller(&webview)?;
    let source = if let Some(s) = custom_source.filter(|x| !x.trim().is_empty()) {
        s
    } else {
        let db_val = state
            .db
            .lock()
            .ok()
            .and_then(|c| storage::get_all_settings(&c).get("update_source").cloned());
        updater::discover_update_source(db_val.as_deref())
    };
    let res = updater::check_for_updates(&source).await?;
    if let Ok(mut guard) = state.last_verified_update.lock() {
        *guard = if res.available { Some(res.clone()) } else { None };
    }
    Ok(res)
}

#[tauri::command]
async fn install_browser_update(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
    download_url: String,
    asset_kind: String,
    sha256: String,
) -> Result<(), String> {
    ensure_chrome_caller(&webview)?;
    let _ = (asset_kind, sha256);
    // Security: ONLY install the exact update verified by check_browser_updates / auto-update loop,
    // never arbitrary URLs or spoofed/empty hashes passed over IPC!
    let verified = state
        .last_verified_update
        .lock()
        .map_err(|_| "update lock error")?
        .clone()
        .ok_or_else(|| "Сначала проверьте наличие обновлений перед установкой".to_string())?;
    if !verified.available || verified.download_url.trim() != download_url.trim() {
        return Err("URL обновления не совпадает с проверенным релизом".into());
    }
    if let Ok(conn) = state.db.lock() {
        storage::log_security_event(
            &conn,
            "info",
            "admin",
            &format!("Запущено автообновление Kuro из {}", verified.download_url),
        );
    }
    updater::download_and_install_update(
        app,
        state.app_data_dir.clone(),
        verified.download_url,
        verified.asset_kind,
        verified.sha256,
    )
    .await
}

fn spawn_auto_update_loop(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(4)).await;
        loop {
            let src = {
                let st = app.state::<AppState>();
                let db_val = st
                    .db
                    .lock()
                    .ok()
                    .and_then(|c| storage::get_all_settings(&c).get("update_source").cloned());
                updater::discover_update_source(db_val.as_deref())
            };
            if !src.is_empty() {
                if let Ok(res) = updater::check_for_updates(&src).await {
                    if res.available {
                        if let Ok(mut guard) = app.state::<AppState>().last_verified_update.lock() {
                            *guard = Some(res.clone());
                        }
                        let _ = app.emit("kuro-update-available", res);
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(1800)).await;
        }
    });
}

fn attach_window_resize_and_cleanup(app: &AppHandle, win: &tauri::Window, win_label: String) {
    let handle = app.clone();
    win.on_window_event(move |event| match event {
        WindowEvent::Resized(size) => {
            downloads::hide_downloads_popup(&handle);
            if let Some(w) = handle.get_window(&win_label) {
                // Critical: Windows sends WM_SIZE (0x0) on minimize (button, taskbar, Win+D).
                // Never resize child WebViews while minimized, otherwise YouTube / Shorts
                // collapses to 200x120, scroll-snaps to the next Short, and auto-plays paused videos!
                if size.width == 0 || size.height == 0 || w.is_minimized().unwrap_or(false) {
                    notify_tabs_minimized(&handle, &win_label, true);
                    return;
                }
                notify_tabs_minimized(&handle, &win_label, false);

                let scale = w.scale_factor().unwrap_or(1.0);
                let logical = size.to_logical::<f64>(scale);
                if logical.width < 100.0 || logical.height < 100.0 {
                    return;
                }
                let (is_max, frame_inset) = compute_window_frame_inset(&w);
                let result = handle
                    .state::<AppState>()
                    .tabs
                    .lock()
                    .ok()
                    .and_then(|mut mgr| {
                        mgr.windows.get_mut(&win_label).map(|ws| {
                            if logical.width > 100.0 && logical.height > 100.0 {
                                ws.last_width = logical.width;
                                ws.last_height = logical.height;
                            }
                            let next_inset = if ws.overlay.video_fullscreen {
                                0.0
                            } else {
                                frame_inset
                            };
                            let frame_changed = ws.last_maximized != Some(is_max)
                                || (ws.frame_inset - next_inset).abs() > 0.1;
                            ws.last_maximized = Some(is_max);
                            ws.frame_inset = next_inset;
                            (ws.snapshot(), frame_changed)
                        })
                    });
                if let Some((snap, frame_changed)) = result {
                    apply_layout_snapshot(&handle, &snap, logical.width, logical.height);
                    if frame_changed {
                        let _ = handle.emit_to(
                            &snap.chrome_label,
                            "kuro-maximized-changed",
                            serde_json::json!({ "maximized": is_max, "inset": frame_inset }),
                        );
                    }
                }
            }
        }
        WindowEvent::Moved(_) => {
            downloads::position_downloads_popup(&handle, &win_label);
        }
        WindowEvent::Focused(true) => {
            if let Some(w) = handle.get_window(&win_label) {
                if !w.is_minimized().unwrap_or(false) {
                    notify_tabs_minimized(&handle, &win_label, false);
                }
            }
        }
        WindowEvent::Focused(false) => {
            let h2 = handle.clone();
            let wl2 = win_label.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let main_focused = h2
                    .get_window(&wl2)
                    .and_then(|w| w.is_focused().ok())
                    .unwrap_or(false);
                let pop_focused = h2
                    .get_webview_window(downloads::DOWNLOADS_POPUP_LABEL)
                    .and_then(|w| w.is_focused().ok())
                    .unwrap_or(false);
                if !main_focused && !pop_focused {
                    downloads::hide_downloads_popup(&h2);
                }
            });
        }
        WindowEvent::Destroyed => {
            downloads::hide_downloads_popup(&handle);
            if win_label == "main" {
                if let Some(pop) = handle.get_webview_window(downloads::DOWNLOADS_POPUP_LABEL) {
                    let _ = pop.close();
                }
            }
            let tab_labels: Vec<String> = handle
                .state::<AppState>()
                .tabs
                .lock()
                .ok()
                .and_then(|mut mgr| mgr.windows.remove(&win_label))
                .map(|ws| ws.tabs.values().map(|t| t.label.clone()).collect())
                .unwrap_or_default();
            for lbl in tab_labels {
                tabs::release_visible_tab_label(&lbl);
                if let Some(wv) = handle.get_webview(&lbl) {
                    let _ = wv.close();
                }
            }
        }
        _ => {}
    });
}

const INTRO_SPLASH_LABEL: &str = "intro-splash";
static SPLASH_GENERATION: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug)]
struct MonitorRect {
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    scale: f64,
}

fn splash_target_mon_store() -> &'static std::sync::OnceLock<Mutex<Option<MonitorRect>>> {
    static STORE: std::sync::OnceLock<Mutex<Option<MonitorRect>>> = std::sync::OnceLock::new();
    &STORE
}

fn get_cursor_pos_phys() -> Option<(i32, i32)> {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct Point {
            x: i32,
            y: i32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetCursorPos(lp_point: *mut Point) -> i32;
        }
        let mut pt = Point { x: 0, y: 0 };
        if unsafe { GetCursorPos(&mut pt) } != 0 {
            return Some((pt.x, pt.y));
        }
    }
    None
}

fn monitor_rect_from_tauri(m: &tauri::Monitor) -> MonitorRect {
    let pos = m.position();
    let sz = m.size();
    MonitorRect {
        x: pos.x,
        y: pos.y,
        w: sz.width.max(640),
        h: sz.height.max(480),
        scale: m.scale_factor().max(0.5),
    }
}

/// Returns the exact physical monitor rect containing the live cursor (the monitor where the user clicked Kuro!).
fn monitor_at_cursor(app: &AppHandle) -> MonitorRect {
    if let Some((cx, cy)) = get_cursor_pos_phys() {
        if let Ok(monitors) = app.available_monitors() {
            for m in &monitors {
                let r = monitor_rect_from_tauri(m);
                if cx >= r.x && cx < r.x + r.w as i32 && cy >= r.y && cy < r.y + r.h as i32 {
                    return r;
                }
            }
        }
    }
    app.primary_monitor()
        .ok()
        .flatten()
        .map(|m| monitor_rect_from_tauri(&m))
        .unwrap_or(MonitorRect {
            x: 0,
            y: 0,
            w: 1920,
            h: 1080,
            scale: 1.0,
        })
}

fn apply_splash_monitor_bounds(splash: &tauri::WebviewWindow, mon: MonitorRect) {
    // Move FIRST (triggers Windows Per-Monitor-V2 DPI switch to target monitor), THEN lock exact physical size!
    let _ = splash.set_position(tauri::PhysicalPosition::new(mon.x, mon.y));
    let _ = splash.set_size(tauri::PhysicalSize::new(mon.w, mon.h));
    let _ = splash.set_position(tauri::PhysicalPosition::new(mon.x, mon.y));
}

fn center_window_on_monitor(win: &tauri::Window, mon: MonitorRect) {
    let target_w = ((1280.0 * mon.scale).round() as u32)
        .min(mon.w.saturating_sub(48).max(900))
        .max(900);
    let target_h = ((800.0 * mon.scale).round() as u32)
        .min(mon.h.saturating_sub(64).max(600))
        .max(600);
    let cx = mon.x + (mon.w.saturating_sub(target_w) / 2) as i32;
    let cy = mon.y + (mon.h.saturating_sub(target_h) / 2) as i32;
    let _ = win.set_position(tauri::PhysicalPosition::new(cx, cy));
    let _ = win.set_size(tauri::PhysicalSize::new(target_w, target_h));
    let _ = win.set_position(tauri::PhysicalPosition::new(cx, cy));
}

fn normalize_intro_style(raw: &str) -> &'static str {
    match raw.trim().to_lowercase().as_str() {
        "yinyang" => "yinyang",
        "eclipse" => "eclipse",
        "curtain" => "curtain",
        "iris" => "iris",
        "wave" => "wave",
        "slice" => "slice",
        "singularity" => "singularity",
        "off" => "off",
        _ => "yinyang",
    }
}

fn read_saved_intro_style(saved_settings: &HashMap<String, String>) -> &'static str {
    let Some(raw) = saved_settings.get("appearance_cfg") else {
        return "yinyang";
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return "yinyang";
    };
    val.get("introStyle")
        .and_then(|v| v.as_str())
        .map(normalize_intro_style)
        .unwrap_or("yinyang")
}

/// Spawns a 100% transparent, borderless, fullscreen WebView2 overlay directly on top of
/// `target_mon` (the EXACT monitor where the user launched Kuro — works across mixed-DPI
/// laptop + 2nd monitor setups!) to play the rich Yin-Yang / Eclipse / Gates / Iris / Wave / Katana intro.
fn spawn_intro_splash(app: &AppHandle, style: &str, target_mon: MonitorRect) -> Result<(), String> {
    let safe_style = normalize_intro_style(style);
    if safe_style == "off" {
        if let Some(main_win) = app.get_window("main") {
            let _ = main_win.show();
            let _ = main_win.set_focus();
        }
        return Ok(());
    }

    let gen = SPLASH_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    if let Some(old) = app.get_webview_window(INTRO_SPLASH_LABEL) {
        let _ = old.close();
    }

    if let Ok(mut guard) = splash_target_mon_store().get_or_init(|| Mutex::new(None)).lock() {
        *guard = Some(target_mon);
    }

    let url = format!("intro.html?style={}", safe_style);
    let splash = tauri::WebviewWindowBuilder::new(app, INTRO_SPLASH_LABEL, WebviewUrl::App(url.into()))
        .title("Kuro Intro")
        .inner_size(target_mon.w as f64 / target_mon.scale, target_mon.h as f64 / target_mon.scale)
        .decorations(false)
        .transparent(true)
        .shadow(false)
        .resizable(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .additional_browser_args(tabs::KURO_WEBVIEW2_ARGS)
        .disable_drag_drop_handler()
        .visible(false)
        .build()
        .map_err(|e| e.to_string())?;

    apply_splash_monitor_bounds(&splash, target_mon);

    // Guarantee alpha=0 WebView2 background before first frame (zero black/white flash on Desktop!)
    #[cfg(windows)]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2Controller2, COREWEBVIEW2_COLOR,
        };
        use windows_core::Interface;

        let _ = splash.with_webview(|platform_wv| {
            let controller = platform_wv.controller();
            if let Ok(ctrl2) = controller.cast::<ICoreWebView2Controller2>() {
                let _ = unsafe {
                    ctrl2.SetDefaultBackgroundColor(COREWEBVIEW2_COLOR {
                        A: 0,
                        R: 0,
                        G: 0,
                        B: 0,
                    })
                };
            }
        });
    }

    // Safety watchdog (generation-guarded so older preview timers never kill a newer preview!)
    let wd_app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(3600)).await;
        if SPLASH_GENERATION.load(Ordering::SeqCst) != gen {
            return;
        }
        if let Some(sp) = wd_app.get_webview_window(INTRO_SPLASH_LABEL) {
            let _ = sp.close();
        }
        if let Some(main_win) = wd_app.get_window("main") {
            if !main_win.is_visible().unwrap_or(true) {
                let _ = main_win.show();
                let _ = main_win.set_focus();
            }
        }
    });

    Ok(())
}

#[tauri::command]
fn intro_splash_ready(app: AppHandle) -> Result<(), String> {
    if let Some(splash) = app.get_webview_window(INTRO_SPLASH_LABEL) {
        if let Ok(guard) = splash_target_mon_store().get_or_init(|| Mutex::new(None)).lock() {
            if let Some(mon) = *guard {
                apply_splash_monitor_bounds(&splash, mon);
            }
        }
        let _ = splash.show();
        let _ = splash.set_focus();
    }
    Ok(())
}

#[tauri::command]
fn intro_reveal_main(app: AppHandle) -> Result<(), String> {
    if let Some(main_win) = app.get_window("main") {
        let _ = main_win.show();
        let _ = main_win.unminimize();
        let _ = main_win.set_focus();
    }
    let snap = app
        .state::<AppState>()
        .tabs
        .lock()
        .ok()
        .and_then(|mgr| mgr.windows.get("main").map(|ws| ws.snapshot()));
    if let Some(s) = snap {
        sync_window_layout(&app, &s);
    }
    let _ = app.emit_to("chrome", "kuro-intro-reveal", ());
    Ok(())
}

#[tauri::command]
fn intro_finished(app: AppHandle) -> Result<(), String> {
    if let Some(main_win) = app.get_window("main") {
        if !main_win.is_visible().unwrap_or(false) {
            let _ = main_win.show();
        }
        let _ = main_win.set_focus();
    }
    if let Some(splash) = app.get_webview_window(INTRO_SPLASH_LABEL) {
        let _ = splash.close();
    }
    tabs::trim_rust_working_set();
    Ok(())
}

#[tauri::command]
async fn preview_intro_splash(app: AppHandle, style: String) -> Result<(), String> {
    let safe_style = normalize_intro_style(&style);
    if safe_style == "off" {
        return Ok(());
    }
    downloads::hide_downloads_popup(&app);
    // Capture the EXACT monitor where the Kuro browser window is currently open BEFORE hiding it!
    let target_mon = app
        .get_window("main")
        .and_then(|w| w.current_monitor().ok().flatten())
        .map(|m| monitor_rect_from_tauri(&m))
        .unwrap_or_else(|| monitor_at_cursor(&app));
    if let Some(old) = app.get_webview_window(INTRO_SPLASH_LABEL) {
        let _ = old.close();
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    if let Some(main_win) = app.get_window("main") {
        let _ = main_win.hide();
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    if let Err(e) = spawn_intro_splash(&app, safe_style, target_mon) {
        if let Some(main_win) = app.get_window("main") {
            let _ = main_win.show();
            let _ = main_win.set_focus();
        }
        return Err(e);
    }
    Ok(())
}

#[tauri::command]
async fn open_new_window(
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let caller_win = caller_window_label(&webview);
    let (win_label, chrome_label) = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let id = mgr.next_window_id;
        mgr.next_window_id += 1;
        let wl = format!("window-{}", id);
        let cl = chrome_webview_label(&wl);
        mgr.windows.insert(
            wl.clone(),
            WindowTabs::new(wl.clone(), cl.clone(), false, 1280.0, 800.0),
        );
        (wl, cl)
    };

    let mut builder = WindowBuilder::new(&app, &win_label)
        .title("Kuro")
        .inner_size(1280.0, 800.0)
        .min_inner_size(900.0, 600.0)
        .theme(Some(Theme::Dark))
        .background_color(Color(5, 5, 7, 255))
        .decorations(false);

    // Offset slightly from caller window when windowed so the new window is immediately visible
    if let Some(src) = app.get_window(&caller_win) {
        if !src.is_maximized().unwrap_or(false) {
            if let Ok(pos) = src.outer_position() {
                let scale = src.scale_factor().unwrap_or(1.0);
                let lx = (pos.x as f64 / scale) + 28.0;
                let ly = (pos.y as f64 / scale) + 28.0;
                builder = builder.position(lx, ly);
            }
        }
    }

    let win = builder.build().map_err(|e| e.to_string())?;

    let chrome = WebviewBuilder::new(
        &chrome_label,
        WebviewUrl::App("index.html?window=secondary".into()),
    )
    .background_color(Color(5, 5, 7, 255))
    .additional_browser_args(tabs::KURO_WEBVIEW2_ARGS)
    .disable_drag_drop_handler();

    let chrome_wv = win
        .add_child(
            chrome,
            LogicalPosition::new(0.0, 0.0),
            LogicalSize::new(1280.0, 800.0),
        )
        .map_err(|e| e.to_string())?;
    apply_webview2_dark_profile(&chrome_wv);

    attach_window_resize_and_cleanup(&app, &win, win_label);
    let _ = win.set_focus();
    Ok(())
}

#[tauri::command]
async fn open_incognito_window(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let (win_label, chrome_label) = {
        let mut mgr = state.tabs.lock().map_err(|_| "lock error")?;
        let id = mgr.next_incognito_id;
        mgr.next_incognito_id += 1;
        let wl = format!("incognito-{}", id);
        let cl = chrome_webview_label(&wl);
        mgr.windows.insert(
            wl.clone(),
            WindowTabs::new(wl.clone(), cl.clone(), true, 1220.0, 760.0),
        );
        (wl, cl)
    };

    let win = WindowBuilder::new(&app, &win_label)
        .title("Kuro · Инкогнито")
        .inner_size(1220.0, 760.0)
        .min_inner_size(900.0, 600.0)
        .theme(Some(Theme::Dark))
        .background_color(Color(5, 5, 7, 255))
        .decorations(false)
        .build()
        .map_err(|e| e.to_string())?;

    let chrome = WebviewBuilder::new(
        &chrome_label,
        WebviewUrl::App("index.html?incognito=1".into()),
    )
    .background_color(Color(5, 5, 7, 255))
    .additional_browser_args(tabs::KURO_WEBVIEW2_ARGS)
    .disable_drag_drop_handler()
    .incognito(true);

    let chrome_wv = win
        .add_child(
            chrome,
            LogicalPosition::new(0.0, 0.0),
            LogicalSize::new(1220.0, 760.0),
        )
        .map_err(|e| e.to_string())?;
    apply_webview2_dark_profile(&chrome_wv);

    attach_window_resize_and_cleanup(&app, &win, win_label);
    Ok(())
}

fn spawn_auto_hibernation_loop(app: AppHandle) {
    // Aggressive 3-tier WebView2 RAM manager:
    //  - Tier 2 (20s idle): Soft-suspend hidden non-audio tabs via TrySuspend() (frees 60-80% RAM, 0ms instant wake)
    //  - Tier 3a (Cap = 3 warm tabs per window): Hibernate oldest extra silent background tabs beyond active + 2
    //  - Tier 3b (auto_sleep_minutes, default 3m): Hibernate silent background tabs after timeout
    const MAX_WARM_BACKGROUND_TABS: usize = 2;
    const SOFT_SUSPEND_SECS: i64 = 20;

    tauri::async_runtime::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let mins = app
                .state::<AppState>()
                .auto_sleep_minutes
                .load(Ordering::Relaxed);
            let idle_threshold = if mins > 0 { (mins * 60) as i64 } else { i64::MAX };
            let now = now_unix_secs();

            let mut to_suspend: Vec<(String, u32, String)> = Vec::new();
            let mut hibernate_candidates: Vec<(String, String, u32, String)> = Vec::new();

            if let Ok(mgr) = app.state::<AppState>().tabs.lock() {
                for ws in mgr.windows.values() {
                    let active = ws.active_id;
                    let mut warm_bg_regular: Vec<(i64, u32, String)> = Vec::new();

                    for (id, tab) in &ws.tabs {
                        if Some(*id) == active || tab.sleeping || tab.url == "kuro://newtab" {
                            continue;
                        }
                        let age = now.saturating_sub(tab.last_active_at);
                        if !tab.pinned && age >= idle_threshold {
                            hibernate_candidates.push((
                                ws.window_label.clone(),
                                ws.chrome_label.clone(),
                                *id,
                                tab.label.clone(),
                            ));
                        } else {
                            if age >= SOFT_SUSPEND_SECS && !tab.soft_suspended {
                                to_suspend.push((ws.window_label.clone(), *id, tab.label.clone()));
                            }
                            if !tab.pinned {
                                warm_bg_regular.push((tab.last_active_at, *id, tab.label.clone()));
                            }
                        }
                    }

                    // Enforce max 2 warm non-pinned background tabs (3 warm total incl. active) when auto-sleep != Off
                    if mins > 0 && warm_bg_regular.len() > MAX_WARM_BACKGROUND_TABS {
                        warm_bg_regular.sort_by_key(|(ts, _, _)| *ts);
                        let excess = warm_bg_regular.len() - MAX_WARM_BACKGROUND_TABS;
                        for (_, id, lbl) in warm_bg_regular.into_iter().take(excess) {
                            hibernate_candidates.push((
                                ws.window_label.clone(),
                                ws.chrome_label.clone(),
                                id,
                                lbl,
                            ));
                        }
                    }
                }
            }

            // Tier 2: Soft-suspend idle hidden tabs once (skips tabs playing audio!)
            for (win_lbl, id, lbl) in to_suspend {
                if let Some(wv) = app.get_webview(&lbl) {
                    if !tabs::native_is_playing_audio(&wv).await {
                        tabs::native_suspend_if_silent(&wv);
                        if let Ok(mut mgr) = app.state::<AppState>().tabs.lock() {
                            if let Some(t) = mgr
                                .windows
                                .get_mut(&win_lbl)
                                .and_then(|ws| ws.tabs.get_mut(&id))
                            {
                                t.soft_suspended = true;
                            }
                        }
                    }
                }
            }

            // Tier 3: Verify no audio playing before closing hibernated tab WebViews
            let mut confirmed_close: Vec<(String, String, u32, String)> = Vec::new();
            for (win_lbl, chrome_lbl, id, lbl) in hibernate_candidates {
                if let Some(wv) = app.get_webview(&lbl) {
                    if tabs::native_is_playing_audio(&wv).await {
                        continue;
                    }
                    confirmed_close.push((win_lbl, chrome_lbl, id, lbl));
                }
            }

            if !confirmed_close.is_empty() {
                let mut per_chrome: std::collections::HashMap<String, Vec<u32>> =
                    std::collections::HashMap::new();
                if let Ok(mut mgr) = app.state::<AppState>().tabs.lock() {
                    for (win_lbl, chrome_lbl, id, _) in &confirmed_close {
                        if let Some(ws) = mgr.windows.get_mut(win_lbl) {
                            if ws.active_id != Some(*id) {
                                if let Some(t) = ws.tabs.get_mut(id) {
                                    t.sleeping = true;
                                    per_chrome.entry(chrome_lbl.clone()).or_default().push(*id);
                                }
                            }
                        }
                    }
                }
                for (_, _, _, lbl) in &confirmed_close {
                    tabs::release_visible_tab_label(lbl);
                    if let Some(wv) = app.get_webview(lbl) {
                        let _ = wv.close();
                    }
                }
                for (chrome_lbl, tab_ids) in per_chrome {
                    let _ = app.emit_to(&chrome_lbl, "kuro-tabs-slept", TabsSleptPayload { tab_ids });
                }
                tabs::trim_rust_working_set();
            }
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    tauri::Builder::default()
        .register_uri_scheme_protocol("kuro-media", |ctx, req| {
            let dir = ctx.app_handle().state::<AppState>().app_data_dir.clone();
            media_store::handle_kuro_media_request(&dir, req)
        })
        .setup(|app| {
            let app_data_dir = app.path().app_data_dir()?;
            let db_path = app_data_dir.join("kuro.db");
            let conn = storage::init_db(db_path).expect("failed to init SQLite");
            storage::mark_stale_downloads_interrupted(&conn);

            // Initialize AES-256-GCM + Windows DPAPI local secrets vault & migrate legacy plaintext keys
            let vault = CryptoVault::init(&app_data_dir);
            let migrated_secrets = storage::migrate_plaintext_secrets(&conn, &vault);
            let (binary_sha256, binary_size) = crypto_vault::compute_self_binary_sha256();

            let saved_settings = storage::get_all_settings(&conn);
            let adblock_enabled = saved_settings
                .get("adblock_enabled")
                .map(|v| v != "0")
                .unwrap_or(true);
            let adblock_wl: Vec<String> = saved_settings
                .get("adblock_whitelist")
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            let auto_sleep_mins = saved_settings
                .get("auto_sleep_minutes")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(3);
            let mono_google = saved_settings
                .get("mono_google")
                .map(|v| v != "0")
                .unwrap_or(true);
            let force_dark_sites = saved_settings
                .get("force_dark_sites")
                .map(|v| v == "1")
                .unwrap_or(false);
            let https_only = saved_settings
                .get("https_only")
                .map(|v| v != "0")
                .unwrap_or(true);
            let privacy_shield = saved_settings
                .get("privacy_shield")
                .map(|v| v != "0")
                .unwrap_or(true);
            let lockdown_mode = saved_settings
                .get("lockdown_mode")
                .map(|v| v == "1")
                .unwrap_or(false);

            // Free Proxies and Free VPN NEVER auto-connect on startup!
            storage::deactivate_all_proxies(&conn);

            // Register Kuro in HKCU RegisteredApplications so Windows Default Apps always sees Kuro
            let _ = default_browser::register_kuro_browser_hkcu();
            let cli_launch_url = default_browser::extract_cli_launch_url();

            storage::log_security_event(
                &conn,
                "info",
                "vault",
                &format!(
                    "Старт Kuro · {} · SHA-256 бинарника {}… · зашифровано ключей при миграции: {}",
                    vault.cipher_label(),
                    binary_sha256.chars().take(12).collect::<String>(),
                    migrated_secrets
                ),
            );

            app.manage(AppState {
                tabs: Mutex::new(TabManager::new()),
                db: Mutex::new(conn),
                vault,
                admin_auth: AdminAuthManager::new(),
                binary_sha256,
                binary_size,
                security: SecurityEngine::new(),
                adblock: AdblockManager::new(adblock_enabled || lockdown_mode, adblock_wl),
                ai_chat: AiChatClient::new(),
                sync_client: CloudSyncClient::new(),
                active_proxy: Mutex::new(None),
                active_tunnel_kind: Mutex::new("direct".to_string()),
                app_data_dir,
                auto_sleep_minutes: AtomicU64::new(auto_sleep_mins),
                mono_google: AtomicBool::new(mono_google),
                force_dark_sites: AtomicBool::new(force_dark_sites),
                https_only: AtomicBool::new(https_only),
                privacy_shield: AtomicBool::new(privacy_shield),
                lockdown_mode: AtomicBool::new(lockdown_mode),
                launch_url: Mutex::new(cli_launch_url),
                last_verified_update: Mutex::new(None),
            });

            let intro_style = read_saved_intro_style(&saved_settings);
            let play_intro = intro_style != "off";
            // Detect the EXACT monitor where the user clicked Kuro (laptop OR 2nd external monitor!)
            let launch_mon = monitor_at_cursor(app.handle());

            let win = WindowBuilder::new(app, "main")
                .title("Kuro")
                .inner_size(1280.0, 800.0)
                .min_inner_size(900.0, 600.0)
                .theme(Some(Theme::Dark))
                .background_color(Color(5, 5, 7, 255))
                .decorations(false)
                .visible(!play_intro)
                .build()?;

            center_window_on_monitor(&win, launch_mon);

            let chrome = WebviewBuilder::new("chrome", WebviewUrl::App("index.html".into()))
                .background_color(Color(5, 5, 7, 255))
                .additional_browser_args(tabs::KURO_WEBVIEW2_ARGS)
                .disable_drag_drop_handler();
            let chrome_wv = win.add_child(
                chrome,
                LogicalPosition::new(0.0, 0.0),
                LogicalSize::new(1280.0, 800.0),
            )?;
            apply_webview2_dark_profile(&chrome_wv);

            attach_window_resize_and_cleanup(app.handle(), &win, "main".to_string());
            if play_intro {
                let _ = spawn_intro_splash(app.handle(), intro_style, launch_mon);
            }
            // Note: downloads-popup is now created LAZILY on first download/click to save ~60MB startup RAM!
            spawn_auto_hibernation_loop(app.handle().clone());
            spawn_auto_update_loop(app.handle().clone());

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            navigate_tab,
            switch_tab,
            close_tab,
            toggle_tab_mute,
            reload_tab,
            sleep_tab,
            sleep_inactive_tabs,
            optimize_memory_now,
            get_live_memory_stats,
            capture_active_tab_screenshot,
            open_screenshot_file,
            toggle_reader_mode,
            set_auto_sleep_minutes,
            set_theme_preferences,
            set_overlay_state,
            focus_chrome,
            get_ai_messages,
            extract_active_tab_context,
            send_ai_message,
            clear_ai_chat,
            get_proxy_profiles,
            add_proxy_profile,
            delete_proxy_profile,
            activate_proxy_profile,
            fetch_free_proxies,
            fetch_free_vpn_directory,
            connect_free_node,
            disconnect_network_tunnel,
            get_network_tunnel_state,
            download_vpngate_ovpn,
            test_proxy_profile,
            get_security_posture,
            set_security_shield_prefs,
            admin_login,
            admin_logout,
            admin_get_dashboard,
            admin_clear_security_logs,
            admin_rotate_vault_key,
            admin_set_lockdown,
            admin_open_chrome_devtools,
            admin_panic_wipe,
            cloud_sync_now,
            export_encrypted_vault,
            import_encrypted_vault,
            check_url_risk,
            scan_url_vt,
            get_vt_quota,
            get_adblock_status,
            set_adblock_enabled,
            toggle_adblock_whitelist,
            get_downloads,
            cancel_download,
            toggle_downloads_popup,
            show_downloads_popup,
            hide_downloads_popup,
            open_all_downloads_in_drawer,
            show_in_folder,
            open_downloaded_file,
            delete_downloaded_file,
            rescan_download,
            clear_downloads,
            tab_eval,
            tab_zoom,
            get_site_zooms,
            set_site_zoom,
            tab_find,
            open_devtools,
            load_session,
            save_session,
            get_tab_groups,
            save_tab_groups,
            get_history,
            clear_history,
            get_bookmarks,
            add_bookmark,
            remove_bookmark,
            get_notes,
            add_note,
            delete_note,
            get_settings,
            set_setting,
            win_control,
            get_window_frame_state,
            get_default_browser_status,
            set_as_default_browser,
            take_launch_url,
            import_chrome_tabs,
            pick_custom_wallpaper,
            delete_custom_wallpaper_file,
            get_app_version,
            check_browser_updates,
            install_browser_update,
            intro_splash_ready,
            intro_reveal_main,
            intro_finished,
            preview_intro_splash,
            open_new_window,
            open_incognito_window
        ])
        .run(tauri::generate_context!())
        .expect("error while running Kuro");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intro_style_supports_all_seven_styles_including_singularity() {
        assert_eq!(normalize_intro_style("yinyang"), "yinyang");
        assert_eq!(normalize_intro_style("eclipse"), "eclipse");
        assert_eq!(normalize_intro_style("curtain"), "curtain");
        assert_eq!(normalize_intro_style("iris"), "iris");
        assert_eq!(normalize_intro_style("wave"), "wave");
        assert_eq!(normalize_intro_style("slice"), "slice");
        assert_eq!(normalize_intro_style("singularity"), "singularity");
        assert_eq!(normalize_intro_style("  SINGULARITY "), "singularity");
        assert_eq!(normalize_intro_style("off"), "off");
        assert_eq!(normalize_intro_style("unknown-style"), "yinyang");

        let mut settings = HashMap::new();
        settings.insert(
            "appearance_cfg".into(),
            r#"{"introStyle":"singularity"}"#.into(),
        );
        assert_eq!(read_saved_intro_style(&settings), "singularity");
    }
}
