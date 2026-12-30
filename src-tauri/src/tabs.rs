use crate::adblock_engine::YOUTUBE_COSMETIC_SCRIPT;
use crate::ai_chat::TabContext;
use crate::{downloads, hardening, proxy, storage, theme_inject, AppState};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

fn visible_tab_labels() -> &'static Mutex<HashSet<String>> {
    static VISIBLE: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    VISIBLE.get_or_init(|| Mutex::new(HashSet::new()))
}
use tauri::webview::{NewWindowResponse, PageLoadEvent, WebviewBuilder};
use tauri::window::Color;
use tauri::{
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, PhysicalPosition, PhysicalSize,
    Webview, WebviewUrl,
};
use url::Url;

pub const TOP_BAR_HEIGHT: f64 = 58.0;
pub const DRAWER_WIDTH_INSET: f64 = 344.0;
pub const FIND_BAR_HEIGHT: f64 = 48.0;

/// Unified ultra-lean WebView2 Chromium flags shared identically by EVERY WebView2 in Kuro
/// (chrome, child tabs, secondary/incognito windows, downloads popup, desktop splash) targeting
/// 100–300 MB total RAM: forces lightweight ANGLE D3D11 instead of 400+ MB D3D12/SkiaGraphite
/// commit pools, caps GPU tile & shader memory, uses 1 raster thread, caps V8 heap with
/// `--optimize-for-size`, disables BackForwardCache/Prerender2/Edge bloat, and limits renderers.
pub const KURO_WEBVIEW2_ARGS: &str = concat!(
    "--use-angle=d3d11 ",
    "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,msEdgeSidebarV2,msImplicitSignIn,PreloadMediaEngagementData,OptimizationHints,Translate,SkiaGraphite,BackForwardCache,Prerender2,MediaRouter ",
    "--force-gpu-mem-available-mb=64 ",
    "--gpu-program-cache-size-kb=4096 ",
    "--disable-gpu-shader-disk-cache ",
    "--num-raster-threads=1 ",
    "--renderer-process-limit=2 ",
    "--js-flags=\"--max-old-space-size=192 --optimize-for-size\" ",
    "--disk-cache-size=26214400 ",
    "--media-cache-size=12582912 ",
    "--disable-background-networking ",
    "--disable-component-update ",
    "--disable-domain-reliability ",
    "--disable-sync"
);

pub fn release_visible_tab_label(label: &str) {
    if let Ok(mut vis) = visible_tab_labels().lock() {
        vis.remove(label);
    }
}

/// Applies `COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW` or `NORMAL` directly on a platform WebView2.
#[cfg(windows)]
pub fn set_platform_memory_low(platform_wv: tauri::webview::PlatformWebview, low: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    };
    use windows_core::Interface;

    let controller = platform_wv.controller();
    if let Ok(core_wv) = unsafe { controller.CoreWebView2() } {
        if let Ok(wv19) = core_wv.cast::<ICoreWebView2_19>() {
            let level = if low {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
            } else {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
            };
            let _ = unsafe { wv19.SetMemoryUsageTargetLevel(level) };
        }
    }
}

/// Resumes a suspended WebView2 (instant 0ms wake without reload) and restores Normal memory target.
#[cfg(windows)]
pub fn resume_platform_webview(platform_wv: tauri::webview::PlatformWebview) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, ICoreWebView2_3, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    };
    use windows_core::Interface;

    let controller = platform_wv.controller();
    if let Ok(core_wv) = unsafe { controller.CoreWebView2() } {
        if let Ok(wv3) = core_wv.cast::<ICoreWebView2_3>() {
            let _ = unsafe { wv3.Resume() };
        }
        if let Ok(wv19) = core_wv.cast::<ICoreWebView2_19>() {
            let _ = unsafe {
                wv19.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL)
            };
        }
    }
}

/// Drops a HIDDEN WebView2 to Low memory and calls `TrySuspend()` (freeing 60-80% of renderer/GPU RAM
/// while preserving instant resume!) — skips suspension if the tab is currently playing audio.
#[cfg(windows)]
pub fn suspend_platform_webview_if_silent(platform_wv: tauri::webview::PlatformWebview) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, ICoreWebView2_3, ICoreWebView2_8,
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
    };
    use webview2_com::TrySuspendCompletedHandler;
    use windows_core::{Interface, BOOL};

    let controller = platform_wv.controller();
    let Ok(core_wv) = (unsafe { controller.CoreWebView2() }) else {
        return;
    };
    if let Ok(wv8) = core_wv.cast::<ICoreWebView2_8>() {
        let mut playing = BOOL(0);
        if unsafe { wv8.IsDocumentPlayingAudio(&mut playing) }.is_ok() && playing.as_bool() {
            return;
        }
    }
    if let Ok(wv19) = core_wv.cast::<ICoreWebView2_19>() {
        let _ =
            unsafe { wv19.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW) };
    }
    if let Ok(wv3) = core_wv.cast::<ICoreWebView2_3>() {
        let handler = TrySuspendCompletedHandler::create(Box::new(|_, _| Ok(())));
        let _ = unsafe { wv3.TrySuspend(&handler) };
    }
}

pub fn native_set_memory_low(wv: &Webview, low: bool) {
    #[cfg(windows)]
    {
        let _ = wv.with_webview(move |pwv| set_platform_memory_low(pwv, low));
    }
    #[cfg(not(windows))]
    {
        let _ = (wv, low);
    }
}

pub fn native_resume_and_normal(wv: &Webview) {
    #[cfg(windows)]
    {
        let _ = wv.with_webview(|pwv| resume_platform_webview(pwv));
    }
    #[cfg(not(windows))]
    {
        let _ = wv;
    }
}

pub fn native_suspend_if_silent(wv: &Webview) {
    #[cfg(windows)]
    {
        let _ = wv.with_webview(|pwv| suspend_platform_webview_if_silent(pwv));
    }
    #[cfg(not(windows))]
    {
        let _ = wv;
    }
}

/// Checks via native `ICoreWebView2_8::IsDocumentPlayingAudio` so hibernation never closes music/video tabs.
pub async fn native_is_playing_audio(wv: &Webview) -> bool {
    #[cfg(windows)]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_8;
        use windows_core::{Interface, BOOL};

        let (tx, rx) = tokio::sync::oneshot::channel::<bool>();
        let tx_cell = Arc::new(Mutex::new(Some(tx)));
        let ok = wv.with_webview(move |platform_wv| {
            let mut is_playing = false;
            let controller = platform_wv.controller();
            if let Ok(core_wv) = unsafe { controller.CoreWebView2() } {
                if let Ok(wv8) = core_wv.cast::<ICoreWebView2_8>() {
                    let mut b = BOOL(0);
                    if unsafe { wv8.IsDocumentPlayingAudio(&mut b) }.is_ok() {
                        is_playing = b.as_bool();
                    }
                }
            }
            if let Ok(mut g) = tx_cell.lock() {
                if let Some(s) = g.take() {
                    let _ = s.send(is_playing);
                }
            }
        });
        if ok.is_ok() {
            if let Ok(Ok(playing)) =
                tokio::time::timeout(std::time::Duration::from_millis(220), rx).await
            {
                return playing;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = wv;
        false
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn SetProcessWorkingSetSize(h_process: isize, min_size: usize, max_size: usize) -> i32;
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
    fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
    fn CloseHandle(h_object: isize) -> i32;
    fn K32GetProcessMemoryInfo(
        process: isize,
        ppsmem_counters: *mut ProcessMemoryCountersEx,
        cb: u32,
    ) -> i32;
    fn GetLocalTime(lp_system_time: *mut SystemTimeWin);
}

#[cfg(windows)]
#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[cfg(windows)]
#[repr(C)]
struct ProcessMemoryCountersEx {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

#[cfg(windows)]
#[repr(C)]
struct ProcessMemoryCountersEx2 {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
    private_working_set_size: usize,
    shared_commit_usage: u64,
}

#[cfg(windows)]
#[repr(C)]
struct SystemTimeWin {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct LiveMemoryStats {
    pub total_private_mb: f64,
    pub commit_mb: f64,
    pub host_mb: f64,
    pub webview_mb: f64,
    pub process_count: usize,
    pub active_tabs: usize,
    pub sleeping_tabs: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct ScreenshotResult {
    pub path: String,
    pub filename: String,
    pub size_bytes: u64,
}

fn round_mb(bytes: u64) -> f64 {
    ((bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0
}

/// Returns `(private_working_set_bytes, private_commit_bytes)` matching Windows Task Manager.
#[cfg(windows)]
fn query_handle_memory_bytes(handle: isize) -> Option<(u64, u64)> {
    let mut c2 = ProcessMemoryCountersEx2 {
        cb: std::mem::size_of::<ProcessMemoryCountersEx2>() as u32,
        page_fault_count: 0,
        peak_working_set_size: 0,
        working_set_size: 0,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: 0,
        peak_pagefile_usage: 0,
        private_usage: 0,
        private_working_set_size: 0,
        shared_commit_usage: 0,
    };
    let ok2 = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            (&mut c2 as *mut ProcessMemoryCountersEx2).cast::<ProcessMemoryCountersEx>(),
            std::mem::size_of::<ProcessMemoryCountersEx2>() as u32,
        )
    };
    if ok2 != 0 {
        let pws = if c2.private_working_set_size > 0 {
            c2.private_working_set_size as u64
        } else if c2.working_set_size > 0 {
            c2.working_set_size as u64
        } else {
            c2.private_usage as u64
        };
        let commit = if c2.private_usage > 0 {
            c2.private_usage as u64
        } else {
            pws
        };
        return Some((pws, commit));
    }

    let mut counters = ProcessMemoryCountersEx {
        cb: std::mem::size_of::<ProcessMemoryCountersEx>() as u32,
        page_fault_count: 0,
        peak_working_set_size: 0,
        working_set_size: 0,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: 0,
        peak_pagefile_usage: 0,
        private_usage: 0,
    };
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            &mut counters,
            std::mem::size_of::<ProcessMemoryCountersEx>() as u32,
        )
    };
    if ok == 0 {
        return None;
    }
    let ws = if counters.working_set_size > 0 {
        counters.working_set_size as u64
    } else {
        counters.private_usage as u64
    };
    let commit = if counters.private_usage > 0 {
        counters.private_usage as u64
    } else {
        ws
    };
    Some((ws, commit))
}

#[cfg(windows)]
fn query_pid_memory_bytes(pid: u32) -> Option<(u64, u64)> {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_VM_READ: u32 = 0x0010;
    if pid == std::process::id() {
        return query_handle_memory_bytes(unsafe { GetCurrentProcess() });
    }
    let mut h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if h == 0 {
        h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    }
    if h == 0 {
        return None;
    }
    let bytes = query_handle_memory_bytes(h);
    unsafe {
        let _ = CloseHandle(h);
    }
    bytes
}

#[cfg(windows)]
fn collect_webview_child_pids() -> Vec<u32> {
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;

    let my_pid = std::process::id();
    let mut entries: Vec<(u32, u32, String)> = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap != INVALID_HANDLE_VALUE && snap != 0 {
        let mut pe = ProcessEntry32W {
            dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0u16; 260],
        };
        if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
            loop {
                let nul_pos = pe
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.sz_exe_file.len());
                let exe_name =
                    String::from_utf16_lossy(&pe.sz_exe_file[..nul_pos]).to_ascii_lowercase();
                entries.push((pe.th32_process_id, pe.th32_parent_process_id, exe_name));
                pe.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
                if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                    break;
                }
            }
        }
        unsafe {
            let _ = CloseHandle(snap);
        }
    }

    let mut tree_pids: HashSet<u32> = HashSet::new();
    let mut webview_pids: Vec<u32> = Vec::new();
    tree_pids.insert(my_pid);

    for _ in 0..12 {
        let mut added = false;
        for (pid, ppid, exe_name) in &entries {
            if *pid != 0
                && tree_pids.contains(ppid)
                && !tree_pids.contains(pid)
                && exe_name == "msedgewebview2.exe"
            {
                tree_pids.insert(*pid);
                webview_pids.push(*pid);
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    webview_pids
}

/// Fast, native Win32 Toolhelp32 + `GetProcessMemoryInfo` (`PROCESS_MEMORY_COUNTERS_EX2`) sampler
/// measuring exact Task Manager Private Working Set (and Private Commit) across Kuro's Rust host
/// + all of its `msedgewebview2.exe` child processes (< 1ms, zero external process spawning).
pub fn collect_live_memory_stats(active_tabs: usize, sleeping_tabs: usize) -> LiveMemoryStats {
    #[cfg(windows)]
    {
        let my_pid = std::process::id();
        let (host_pws, host_commit) = query_pid_memory_bytes(my_pid).unwrap_or((0, 0));
        let webview_pids = collect_webview_child_pids();

        let mut webview_pws: u64 = 0;
        let mut webview_commit: u64 = 0;
        let mut webview_count: usize = 0;
        for pid in webview_pids {
            if let Some((pws, commit)) = query_pid_memory_bytes(pid) {
                webview_pws = webview_pws.saturating_add(pws);
                webview_commit = webview_commit.saturating_add(commit);
                webview_count += 1;
            }
        }

        let total_pws = host_pws.saturating_add(webview_pws);
        let total_commit = host_commit.saturating_add(webview_commit);
        LiveMemoryStats {
            total_private_mb: round_mb(total_pws),
            commit_mb: round_mb(total_commit),
            host_mb: round_mb(host_pws),
            webview_mb: round_mb(webview_pws),
            process_count: 1 + webview_count,
            active_tabs,
            sleeping_tabs,
        }
    }
    #[cfg(not(windows))]
    {
        LiveMemoryStats {
            total_private_mb: 0.0,
            commit_mb: 0.0,
            host_mb: 0.0,
            webview_mb: 0.0,
            process_count: 1,
            active_tabs,
            sleeping_tabs,
        }
    }
}

pub fn format_screenshot_stem(
    year: u16,
    month: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
) -> String {
    format!(
        "kuro-{:04}{:02}{:02}-{:02}{:02}{:02}",
        year, month, day, hour, minute, second
    )
}

fn current_local_screenshot_stem() -> String {
    #[cfg(windows)]
    {
        let mut st = SystemTimeWin {
            year: 2026,
            month: 1,
            day_of_week: 0,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        unsafe { GetLocalTime(&mut st) };
        format_screenshot_stem(st.year, st.month, st.day, st.hour, st.minute, st.second)
    }
    #[cfg(not(windows))]
    {
        let secs = now_unix_secs().max(0);
        format!("kuro-{}", secs)
    }
}

pub fn resolve_screenshot_save_path_in(
    candidate_dirs: &[std::path::PathBuf],
    stem: &str,
) -> Result<std::path::PathBuf, String> {
    for dir in candidate_dirs {
        if std::fs::create_dir_all(dir).is_ok() {
            let primary = dir.join(format!("{}.png", stem));
            if !primary.exists() {
                return Ok(primary);
            }
            for idx in 2..=99 {
                let candidate = dir.join(format!("{}-{}.png", stem, idx));
                if !candidate.exists() {
                    return Ok(candidate);
                }
            }
        }
    }
    Err("Не удалось создать папку для сохранения скриншота".into())
}

pub fn resolve_default_screenshot_path() -> Result<std::path::PathBuf, String> {
    let home = std::env::var("USERPROFILE").map_err(|_| "Переменная USERPROFILE не найдена")?;
    let home_pb = std::path::PathBuf::from(home);
    let dirs = vec![
        home_pb.join("Pictures").join("Kuro Screenshots"),
        home_pb.join("Downloads"),
    ];
    let stem = current_local_screenshot_stem();
    resolve_screenshot_save_path_in(&dirs, &stem)
}

/// Captures a crisp PNG screenshot of a WebView2 using native `ICoreWebView2::CapturePreview`.
pub async fn capture_webview_png(wv: &Webview) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    {
        use webview2_com::CapturePreviewCompletedHandler;
        use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG;
        use windows::Win32::Foundation::HGLOBAL;
        use windows::Win32::System::Com::StructuredStorage::CreateStreamOnHGlobal;
        use windows::Win32::System::Com::{STATFLAG_NONAME, STATSTG, STREAM_SEEK_SET};

        fn send_once(
            cell: &Mutex<Option<tokio::sync::oneshot::Sender<Result<Vec<u8>, String>>>>,
            val: Result<Vec<u8>, String>,
        ) {
            if let Ok(mut g) = cell.lock() {
                if let Some(s) = g.take() {
                    let _ = s.send(val);
                }
            }
        }

        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Vec<u8>, String>>();
        let tx_cell = Arc::new(Mutex::new(Some(tx)));
        let tx_dispatch = tx_cell.clone();

        let dispatch_res = wv.with_webview(move |platform_wv| {
            let controller = platform_wv.controller();
            let core_wv = match unsafe { controller.CoreWebView2() } {
                Ok(c) => c,
                Err(e) => {
                    send_once(&tx_dispatch, Err(format!("WebView2 недоступен: {}", e)));
                    return;
                }
            };

            let stream = match unsafe { CreateStreamOnHGlobal(HGLOBAL::default(), true) } {
                Ok(s) => s,
                Err(e) => {
                    send_once(
                        &tx_dispatch,
                        Err(format!("Не удалось создать поток IStream: {}", e)),
                    );
                    return;
                }
            };

            let stream_cb = stream.clone();
            let tx_cb = tx_dispatch.clone();
            let handler = CapturePreviewCompletedHandler::create(Box::new(move |res| {
                let out = (|| -> Result<Vec<u8>, String> {
                    res.map_err(|e| format!("Ошибка CapturePreview: {}", e))?;
                    let mut stat = STATSTG::default();
                    unsafe { stream_cb.Stat(&mut stat, STATFLAG_NONAME) }
                        .map_err(|e| format!("Ошибка Stat IStream: {}", e))?;
                    let total_u64 = stat.cbSize;
                    if total_u64 == 0 {
                        return Err("WebView2 вернул пустой скриншот".into());
                    }
                    if total_u64 > 64 * 1024 * 1024 {
                        return Err("Скриншот превышает безопасный лимит 64 МБ".into());
                    }
                    let expected = total_u64 as usize;
                    unsafe { stream_cb.Seek(0, STREAM_SEEK_SET, None) }
                        .map_err(|e| format!("Ошибка Seek IStream: {}", e))?;
                    let mut buf = Vec::with_capacity(expected);
                    let mut chunk = vec![0u8; 65536];
                    while buf.len() < expected {
                        let mut read_n = 0u32;
                        let want = (expected - buf.len()).min(chunk.len()) as u32;
                        let hr = unsafe {
                            stream_cb.Read(
                                chunk.as_mut_ptr() as *mut core::ffi::c_void,
                                want,
                                Some(&mut read_n),
                            )
                        };
                        if hr.is_err() {
                            return Err(format!("Ошибка чтения PNG: {:?}", hr));
                        }
                        if read_n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..read_n as usize]);
                    }
                    if buf.len() < 8 || &buf[..8] != b"\x89PNG\r\n\x1a\n" {
                        return Err("Некорректный формат PNG-снимка".into());
                    }
                    Ok(buf)
                })();
                send_once(&tx_cb, out);
                Ok(())
            }));

            if let Err(e) = unsafe {
                core_wv.CapturePreview(
                    COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG,
                    &stream,
                    &handler,
                )
            } {
                send_once(&tx_dispatch, Err(format!("Не удалось снять скриншот: {}", e)));
            }
        });

        if let Err(e) = dispatch_res {
            if let Ok(mut g) = tx_cell.lock() {
                let _ = g.take();
            }
            return Err(format!("Не удалось обратиться к WebView2: {}", e));
        }

        match tokio::time::timeout(std::time::Duration::from_secs(8), rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err("Канал скриншота был прерван".into()),
            Err(_) => Err("Превышено время ожидания создания скриншота".into()),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = wv;
        Err("Скриншоты WebView2 поддерживаются только на Windows".into())
    }
}

/// Script executed inside a child WebView2 to toggle Picture-in-Picture (PiP) on the best video.
pub const PIP_TOGGLE_SCRIPT: &str = r#"(() => {
  try {
    if (document.pictureInPictureElement) {
      document.exitPictureInPicture().catch(() => {});
      return 'exited';
    }
    const videos = [];
    const collect = (root) => {
      if (!root) return;
      try {
        root.querySelectorAll('video').forEach((v) => videos.push(v));
        root.querySelectorAll('*').forEach((el) => {
          if (el.shadowRoot) collect(el.shadowRoot);
        });
      } catch (_) {}
    };
    collect(document);
    if (!videos.length) return 'no-video';
    const scored = videos
      .filter((v) => v && v.readyState >= 1)
      .map((v) => {
        const r = v.getBoundingClientRect();
        const area = Math.max(0, r.width) * Math.max(0, r.height);
        const playing = !v.paused && !v.ended ? 1 : 0;
        return { v, score: playing * 1e9 + area + (v.readyState * 1000) };
      })
      .sort((a, b) => b.score - a.score);
    const target = (scored[0] && scored[0].v) || videos[0];
    if (!target || typeof target.requestPictureInPicture !== 'function') return 'unsupported';
    try { target.disablePictureInPicture = false; target.removeAttribute('disablepictureinpicture'); } catch (_) {}
    const p = target.requestPictureInPicture();
    if (p && typeof p.catch === 'function') p.catch(() => {});
    return 'entered';
  } catch (e) {
    return 'error';
  }
})()"#;

/// Executes a short JS snippet returning a JSON string result inside a child WebView2.
async fn eval_webview_string_result(wv: &Webview, script: &'static str) -> Result<String, String> {
    #[cfg(windows)]
    {
        use webview2_com::ExecuteScriptCompletedHandler;
        use windows_core::HSTRING;

        let (tx, rx) = tokio::sync::oneshot::channel::<Result<String, String>>();
        let tx_cell = Arc::new(Mutex::new(Some(tx)));
        let tx_dispatch = tx_cell.clone();

        let dispatch_res = wv.with_webview(move |platform_wv| {
            let controller = platform_wv.controller();
            let Ok(core_wv) = (unsafe { controller.CoreWebView2() }) else {
                if let Ok(mut g) = tx_dispatch.lock() {
                    if let Some(s) = g.take() {
                        let _ = s.send(Err("WebView2 недоступен".into()));
                    }
                }
                return;
            };
            let script_h = HSTRING::from(script);
            let tx_cb = tx_dispatch.clone();
            let handler = ExecuteScriptCompletedHandler::create(Box::new(move |hr, res_str| {
                let out = if hr.is_ok() {
                    let parsed = serde_json::from_str::<String>(res_str.trim())
                        .unwrap_or_else(|_| res_str.trim().trim_matches('"').to_string());
                    Ok(parsed)
                } else {
                    Err("Ошибка выполнения скрипта медиа".into())
                };
                if let Ok(mut g) = tx_cb.lock() {
                    if let Some(s) = g.take() {
                        let _ = s.send(out);
                    }
                }
                Ok(())
            }));
            let _ = unsafe { core_wv.ExecuteScript(&script_h, &handler) };
        });

        if let Err(e) = dispatch_res {
            if let Ok(mut g) = tx_cell.lock() {
                let _ = g.take();
            }
            return Err(e.to_string());
        }

        match tokio::time::timeout(std::time::Duration::from_secs(3), rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err("Канал медиа-команды закрыт".into()),
            Err(_) => Err("Превышено время ожидания медиа-команды".into()),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (wv, script);
        Err("Медиа-управление поддерживается только на Windows".into())
    }
}

pub async fn toggle_webview_pip(wv: &Webview) -> Result<String, String> {
    eval_webview_string_result(wv, PIP_TOGGLE_SCRIPT).await
}

/// Toggles Kuro's safe sanitized Monochrome Reader Mode overlay in a child WebView2
/// and returns `true` if Reader Mode is now active, or `false` if closed.
pub async fn toggle_webview_reader_mode(wv: &Webview) -> Result<bool, String> {
    #[cfg(windows)]
    {
        use webview2_com::ExecuteScriptCompletedHandler;
        use windows_core::HSTRING;

        let (tx, rx) = tokio::sync::oneshot::channel::<Result<bool, String>>();
        let tx_cell = Arc::new(Mutex::new(Some(tx)));
        let tx_dispatch = tx_cell.clone();

        let dispatch_res = wv.with_webview(move |platform_wv| {
            let controller = platform_wv.controller();
            let Ok(core_wv) = (unsafe { controller.CoreWebView2() }) else {
                if let Ok(mut g) = tx_dispatch.lock() {
                    if let Some(s) = g.take() {
                        let _ = s.send(Err("WebView2 недоступен".into()));
                    }
                }
                return;
            };
            let script_h = HSTRING::from(theme_inject::READER_MODE_TOGGLE_SCRIPT);
            let tx_cb = tx_dispatch.clone();
            let handler = ExecuteScriptCompletedHandler::create(Box::new(move |hr, res_str| {
                let out = if hr.is_ok() {
                    Ok(res_str.trim() == "true")
                } else {
                    Err("Не удалось переключить режим чтения".into())
                };
                if let Ok(mut g) = tx_cb.lock() {
                    if let Some(s) = g.take() {
                        let _ = s.send(out);
                    }
                }
                Ok(())
            }));
            let _ = unsafe { core_wv.ExecuteScript(&script_h, &handler) };
        });

        if let Err(e) = dispatch_res {
            if let Ok(mut g) = tx_cell.lock() {
                let _ = g.take();
            }
            return Err(e.to_string());
        }

        match tokio::time::timeout(std::time::Duration::from_secs(3), rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err("Канал режима чтения закрыт".into()),
            Err(_) => Err("Превышено время ожидания режима чтения".into()),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = wv;
        Err("Режим чтения поддерживается только на Windows".into())
    }
}

/// Asks Windows Memory Manager to trim unused resident pages across Kuro's Rust host
/// AND every child `msedgewebview2.exe` process (browser, GPU, renderer, network, storage),
/// safely releasing standby pages and keeping live RAM within the 100–300 MB target.
pub fn trim_rust_working_set() {
    #[cfg(windows)]
    {
        const PROCESS_SET_QUOTA: u32 = 0x0100;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

        unsafe {
            let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
        }
        for pid in collect_webview_child_pids() {
            let h = unsafe {
                OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
            };
            if h != 0 {
                unsafe {
                    let _ = SetProcessWorkingSetSize(h, usize::MAX, usize::MAX);
                    let _ = CloseHandle(h);
                }
            }
        }
    }
}

/// Suppresses Chromium's duplicate default XBUTTON1/XBUTTON2 action inside child WebView2
/// tabs so Kuro's unified Win32 Mouse4/Mouse5 handler performs exactly one Chrome-identical
/// Back/Forward step (including clean Back -> New Tab -> Forward transitions).
pub const CHILD_MOUSE_NAV_GUARD_SCRIPT: &str = r#"(() => {
  if (window.__kuroMouseNavGuard) return;
  window.__kuroMouseNavGuard = true;
  const blockSideDefault = (e) => {
    if (e && (e.button === 3 || e.button === 4)) {
      e.preventDefault();
    }
  };
  window.addEventListener('mousedown', blockSideDefault, true);
  window.addEventListener('mouseup', blockSideDefault, true);
  window.addEventListener('auxclick', blockSideDefault, true);
})();"#;

#[cfg(windows)]
#[repr(C)]
#[derive(Copy, Clone)]
struct WinPoint {
    x: i32,
    y: i32,
}

#[cfg(windows)]
#[repr(C)]
struct WinRect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[cfg(windows)]
#[repr(C)]
struct RawInputDevice {
    us_usage_page: u16,
    us_usage: u16,
    dw_flags: u32,
    hwnd_target: isize,
}

#[cfg(windows)]
#[repr(C)]
struct RawInputHeader {
    dw_type: u32,
    dw_size: u32,
    h_device: isize,
    w_param: usize,
}

#[cfg(windows)]
#[repr(C)]
struct RawMouse {
    us_flags: u16,
    _pad: u16,
    us_button_flags: u16,
    us_button_data: u16,
    ul_raw_buttons: u32,
    l_last_x: i32,
    l_last_y: i32,
    ul_extra_information: u32,
}

#[cfg(windows)]
#[repr(C)]
struct RawInputMouse {
    header: RawInputHeader,
    mouse: RawMouse,
}

#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn RegisterRawInputDevices(
        p_raw_input_devices: *const RawInputDevice,
        ui_num_devices: u32,
        cb_size: u32,
    ) -> i32;
    fn GetRawInputData(
        h_raw_input: isize,
        ui_command: u32,
        p_data: *mut core::ffi::c_void,
        pcb_size: *mut u32,
        cb_size_header: u32,
    ) -> u32;
    fn GetForegroundWindow() -> isize;
    fn GetAncestor(hwnd: isize, ga_flags: u32) -> isize;
    fn GetCursorPos(lp_point: *mut WinPoint) -> i32;
    fn GetWindowRect(hwnd: isize, lp_rect: *mut WinRect) -> i32;
    fn WindowFromPoint(point: WinPoint) -> isize;
}

#[cfg(windows)]
#[link(name = "comctl32")]
extern "system" {
    fn SetWindowSubclass(
        hwnd: isize,
        pfn_subclass: unsafe extern "system" fn(isize, u32, usize, isize, usize, usize) -> isize,
        uid_subclass: usize,
        dw_ref_data: usize,
    ) -> i32;
    fn DefSubclassProc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn RemoveWindowSubclass(
        hwnd: isize,
        pfn_subclass: unsafe extern "system" fn(isize, u32, usize, isize, usize, usize) -> isize,
        uid_subclass: usize,
    ) -> i32;
}

/// Decodes Win32 Raw Input mouse side-button **release (UP)** flags (`RI_MOUSE_BUTTON_4_UP` /
/// `RI_MOUSE_BUTTON_5_UP`) so `WM_INPUT`, `WM_XBUTTONUP`, `WM_APPCOMMAND`, and chrome `mouseup`
/// all align on button release (Chrome-identical) and deduplicate within `<5ms` even when a
/// side button is held down for >= 160ms.
pub fn decode_raw_mouse_side_action(us_button_flags: u16) -> Option<&'static str> {
    const RI_MOUSE_BUTTON_4_UP: u16 = 0x0080;
    const RI_MOUSE_BUTTON_5_UP: u16 = 0x0200;
    if (us_button_flags & RI_MOUSE_BUTTON_4_UP) != 0 {
        Some("back")
    } else if (us_button_flags & RI_MOUSE_BUTTON_5_UP) != 0 {
        Some("forward")
    } else {
        None
    }
}

pub fn decode_appcommand_nav_action(lparam: isize) -> Option<&'static str> {
    const APPCOMMAND_BROWSER_BACKWARD: u16 = 1;
    const APPCOMMAND_BROWSER_FORWARD: u16 = 2;
    const APPCOMMAND_BROWSER_REFRESH: u16 = 3;
    let cmd = (((lparam as usize) >> 16) & 0x0FFF) as u16;
    match cmd {
        APPCOMMAND_BROWSER_BACKWARD => Some("back"),
        APPCOMMAND_BROWSER_FORWARD => Some("forward"),
        APPCOMMAND_BROWSER_REFRESH => Some("reload"),
        _ => None,
    }
}

pub fn decode_xbutton_nav_action(wparam: usize) -> Option<&'static str> {
    const XBUTTON1: u16 = 0x0001;
    const XBUTTON2: u16 = 0x0002;
    let btn = ((wparam >> 16) & 0xFFFF) as u16;
    match btn {
        XBUTTON1 => Some("back"),
        XBUTTON2 => Some("forward"),
        _ => None,
    }
}

/// Pure, deterministic Mouse4/Mouse5 deduplication state shared across `WM_INPUT` (UP),
/// `WM_XBUTTONUP`, and `WM_APPCOMMAND`:
/// - All mouse side-button sources fire on button release (UP) and deduplicate cleanly within 160ms.
/// - Per-action timestamps ensure rapid Back -> Forward is never swallowed.
#[derive(Default, Debug)]
pub struct MouseNavDedup {
    last_emit_ms: [Option<u64>; 3],
}

impl MouseNavDedup {
    const DEDUP_WINDOW_MS: u64 = 160;

    fn action_slot(action: &str) -> Option<usize> {
        match action {
            "back" => Some(0),
            "forward" => Some(1),
            "reload" => Some(2),
            _ => None,
        }
    }

    pub fn try_emit(&mut self, action: &'static str, now_ms: u64) -> Option<&'static str> {
        let slot = Self::action_slot(action)?;
        if let Some(prev) = self.last_emit_ms[slot] {
            if now_ms.saturating_sub(prev) < Self::DEDUP_WINDOW_MS {
                return None;
            }
        }
        self.last_emit_ms[slot] = Some(now_ms);
        Some(action)
    }

    pub fn on_raw_input(
        &mut self,
        us_button_flags: u16,
        inside_fg_window: bool,
        now_ms: u64,
    ) -> Option<&'static str> {
        if !inside_fg_window {
            return None;
        }
        let act = decode_raw_mouse_side_action(us_button_flags)?;
        self.try_emit(act, now_ms)
    }

    pub fn on_xbutton_up(&mut self, wparam: usize, now_ms: u64) -> Option<&'static str> {
        let act = decode_xbutton_nav_action(wparam)?;
        self.try_emit(act, now_ms)
    }

    pub fn on_appcommand(&mut self, lparam: isize, now_ms: u64) -> Option<&'static str> {
        let act = decode_appcommand_nav_action(lparam)?;
        self.try_emit(act, now_ms)
    }
}

#[cfg(windows)]
struct MouseNavContext {
    app: AppHandle,
    window_label: String,
    chrome_label: String,
    dedup: Mutex<MouseNavDedup>,
}

#[cfg(windows)]
const KURO_MOUSE_SUBCLASS_ID: usize = 0x4B55_524F; // 'KURO'

#[cfg(windows)]
fn emit_mouse_nav(ctx: &MouseNavContext, action: &'static str) {
    let _ = ctx.app.emit_to(
        &ctx.chrome_label,
        "kuro-shortcut",
        ShortcutPayload {
            action: action.to_string(),
        },
    );
}

#[cfg(windows)]
unsafe extern "system" fn kuro_mouse_nav_subclass_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
    _uid: usize,
    dw_ref_data: usize,
) -> isize {
    const WM_NCDESTROY: u32 = 0x0082;
    const WM_INPUT: u32 = 0x00FF;
    const WM_XBUTTONDOWN: u32 = 0x020B;
    const WM_XBUTTONUP: u32 = 0x020C;
    const WM_EXITSIZEMOVE: u32 = 0x0232;
    const WM_APPCOMMAND: u32 = 0x0319;
    const RID_INPUT: u32 = 0x1000_0003;
    const RIM_TYPEMOUSE: u32 = 0;
    const GA_ROOT: u32 = 2;
    const GA_ROOTOWNER: u32 = 3;

    if msg == WM_NCDESTROY {
        let _ = RemoveWindowSubclass(hwnd, kuro_mouse_nav_subclass_proc, KURO_MOUSE_SUBCLASS_ID);
        if dw_ref_data != 0 {
            let _ = Box::from_raw(dw_ref_data as *mut MouseNavContext);
        }
        return DefSubclassProc(hwnd, msg, wparam, lparam);
    }

    if dw_ref_data != 0 {
        let ctx = &*(dw_ref_data as *const MouseNavContext);
        match msg {
            WM_INPUT => {
                // Only emit when THIS Kuro window (or its owned child WebView2) is foreground,
                // the cursor is physically inside THIS Kuro window's bounds (multi-monitor safe),
                // AND the topmost window under the cursor belongs to THIS Kuro window (so an
                // Always-On-Top PiP window or overlapping popup never navigates Kuro underneath).
                let fg = GetForegroundWindow();
                let is_fg = fg != 0
                    && (fg == hwnd
                        || GetAncestor(fg, GA_ROOT) == hwnd
                        || GetAncestor(fg, GA_ROOTOWNER) == hwnd);
                if is_fg {
                    let mut pt = WinPoint { x: 0, y: 0 };
                    let mut rc = WinRect {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    if GetCursorPos(&mut pt) != 0
                        && GetWindowRect(hwnd, &mut rc) != 0
                        && pt.x >= rc.left
                        && pt.x < rc.right
                        && pt.y >= rc.top
                        && pt.y < rc.bottom
                    {
                        let wfp = WindowFromPoint(pt);
                        let top_belongs_here =
                            wfp == 0 || wfp == hwnd || GetAncestor(wfp, GA_ROOT) == hwnd;
                        if top_belongs_here {
                            let mut raw = std::mem::zeroed::<RawInputMouse>();
                            let mut size = std::mem::size_of::<RawInputMouse>() as u32;
                            let copied = GetRawInputData(
                                lparam,
                                RID_INPUT,
                                (&mut raw as *mut RawInputMouse).cast::<core::ffi::c_void>(),
                                &mut size,
                                std::mem::size_of::<RawInputHeader>() as u32,
                            );
                            if copied != u32::MAX
                                && copied >= std::mem::size_of::<RawInputMouse>() as u32
                                && raw.header.dw_type == RIM_TYPEMOUSE
                            {
                                let act = ctx.dedup.lock().ok().and_then(|mut g| {
                                    g.on_raw_input(raw.mouse.us_button_flags, true, now_millis())
                                });
                                if let Some(a) = act {
                                    emit_mouse_nav(ctx, a);
                                }
                            }
                        }
                    }
                }
            }
            WM_XBUTTONDOWN => {
                if decode_xbutton_nav_action(wparam).is_some() {
                    return 1;
                }
            }
            WM_XBUTTONUP => {
                if decode_xbutton_nav_action(wparam).is_some() {
                    let act = ctx
                        .dedup
                        .lock()
                        .ok()
                        .and_then(|mut g| g.on_xbutton_up(wparam, now_millis()));
                    if let Some(a) = act {
                        emit_mouse_nav(ctx, a);
                    }
                    return 1;
                }
            }
            WM_EXITSIZEMOVE => {
                crate::handle_window_exit_size_move(&ctx.app, &ctx.window_label);
            }
            WM_APPCOMMAND => {
                if decode_appcommand_nav_action(lparam).is_some() {
                    let act = ctx
                        .dedup
                        .lock()
                        .ok()
                        .and_then(|mut g| g.on_appcommand(lparam, now_millis()));
                    if let Some(a) = act {
                        emit_mouse_nav(ctx, a);
                    }
                    return 1;
                }
            }
            _ => {}
        }
    }

    DefSubclassProc(hwnd, msg, wparam, lparam)
}

#[cfg(windows)]
pub fn register_window_raw_mouse_target(win: &tauri::Window) {
    const HID_USAGE_PAGE_GENERIC: u16 = 0x01;
    const HID_USAGE_GENERIC_MOUSE: u16 = 0x02;
    const RIDEV_INPUTSINK: u32 = 0x0000_0100;

    if let Ok(hwnd) = win.hwnd() {
        let rid = RawInputDevice {
            us_usage_page: HID_USAGE_PAGE_GENERIC,
            us_usage: HID_USAGE_GENERIC_MOUSE,
            dw_flags: RIDEV_INPUTSINK,
            hwnd_target: hwnd.0 as isize,
        };
        unsafe {
            let _ = RegisterRawInputDevices(
                &rid,
                1,
                std::mem::size_of::<RawInputDevice>() as u32,
            );
        }
    }
}

#[cfg(not(windows))]
pub fn register_window_raw_mouse_target(_win: &tauri::Window) {}

/// Returns true while the physical primary mouse button (VK_LBUTTON) is currently pressed.
pub fn is_lbutton_down() -> bool {
    #[cfg(windows)]
    {
        const VK_LBUTTON: i32 = 0x01;
        #[link(name = "user32")]
        extern "system" {
            fn GetAsyncKeyState(vkey: i32) -> i16;
        }
        ((unsafe { GetAsyncKeyState(VK_LBUTTON) }) as u16 & 0x8000) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Hands off a live native 144Hz Win32 window drag (`WM_NCLBUTTONDOWN` + `HTCAPTION`) to `win`
/// when the user is still holding down the left mouse button (used for Chrome-identical live tab
/// tear-off and 1-tab window dragging). Returns `true` if drag handoff was posted.
pub fn start_native_drag_if_lbutton_down(win: &tauri::Window) -> bool {
    #[cfg(windows)]
    {
        if !is_lbutton_down() {
            return false;
        }
        const WM_NCLBUTTONDOWN: u32 = 0x00A1;
        const HTCAPTION: usize = 2;
        #[link(name = "user32")]
        extern "system" {
            fn ReleaseCapture() -> i32;
            fn SetForegroundWindow(hwnd: isize) -> i32;
            fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
        }
        if let Ok(hwnd) = win.hwnd() {
            let h = hwnd.0 as isize;
            let mut pt = WinPoint { x: 0, y: 0 };
            unsafe {
                let _ = ReleaseCapture();
                let _ = SetForegroundWindow(h);
                let _ = GetCursorPos(&mut pt);
                let lp = (((pt.y as i16) as u16 as u32) << 16) | ((pt.x as i16) as u16 as u32);
                let _ = PostMessageW(h, WM_NCLBUTTONDOWN, HTCAPTION, lp as isize);
            }
            return true;
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = win;
        false
    }
}

/// Installs Kuro's Chrome-identical Mouse4 (Back) / Mouse5 (Forward) Win32 window subclass
/// on a top-level Tauri window so side buttons work everywhere (child WebView2 tabs, iframes,
/// videos, New Tab, Top Bar, secondary/incognito windows) without leaking into other apps.
pub fn attach_window_mouse_nav(app: &AppHandle, win: &tauri::Window, chrome_label: String) {
    #[cfg(windows)]
    {
        if let Ok(hwnd) = win.hwnd() {
            let hwnd_val = hwnd.0 as isize;
            let ctx = Box::new(MouseNavContext {
                app: app.clone(),
                window_label: win.label().to_string(),
                chrome_label,
                dedup: Mutex::new(MouseNavDedup::default()),
            });
            let ptr = Box::into_raw(ctx) as usize;
            let ok = unsafe {
                SetWindowSubclass(
                    hwnd_val,
                    kuro_mouse_nav_subclass_proc,
                    KURO_MOUSE_SUBCLASS_ID,
                    ptr,
                )
            };
            if ok == 0 {
                unsafe {
                    let _ = Box::from_raw(ptr as *mut MouseNavContext);
                }
            } else {
                register_window_raw_mouse_target(win);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (app, win, chrome_label);
    }
}

pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Serialize, Clone, Copy, Default)]
pub struct OverlayState {
    pub drawer_open: bool,
    pub popover_open: bool,
    pub find_open: bool,
    pub video_fullscreen: bool,
}

#[derive(Serialize, Clone)]
pub struct TabMeta {
    pub id: u32,
    pub label: String,
    pub url: String,
    pub title: String,
    pub favicon: String,
    pub pinned: bool,
    pub sleeping: bool,
    #[serde(skip)]
    pub soft_suspended: bool,
    pub muted: bool,
    pub zoom: f64,
    #[serde(skip)]
    pub last_zoom_domain: Option<String>,
    pub last_history_url: String,
    pub last_active_at: i64,
}

#[derive(Serialize, Clone)]
pub struct TabUpdatePayload {
    pub tab_id: u32,
    pub url: Option<String>,
    pub title: Option<String>,
    pub favicon: Option<String>,
    pub loading: Option<bool>,
    pub can_go_back: Option<bool>,
    pub can_go_forward: Option<bool>,
}

#[derive(Serialize, Clone)]
struct ShortcutPayload {
    action: String,
}

#[derive(Serialize, Clone)]
struct OpenTabPayload {
    url: String,
}

#[derive(Serialize, Clone)]
struct FullscreenPayload {
    fullscreen: bool,
}

#[derive(Serialize, Clone)]
pub struct TabsSleptPayload {
    pub tab_ids: Vec<u32>,
}

#[derive(Serialize, Clone)]
struct AdblockCountPayload {
    blocked_total: u64,
}

#[derive(Serialize, Clone)]
struct DownloadStartedPayload {
    id: i64,
    filename: String,
    favicon: String,
    tab_id: u32,
}

#[derive(Serialize, Clone)]
struct CloseTransientTabPayload {
    tab_id: u32,
}

#[derive(Clone)]
pub struct LayoutSnapshot {
    pub window_label: String,
    pub chrome_label: String,
    pub overlay: OverlayState,
    pub active_id: Option<u32>,
    pub width: f64,
    pub height: f64,
    pub frame_inset: f64,
    pub incognito_data_dir: Option<std::path::PathBuf>,
    pub tabs: Vec<(u32, String, bool)>,
}

#[derive(Clone, Debug)]
pub struct ArmedDockTab {
    pub url: String,
    pub title: String,
    pub favicon: String,
    pub muted: bool,
    pub pinned: bool,
}

pub struct WindowTabs {
    pub window_label: String,
    pub chrome_label: String,
    pub is_incognito: bool,
    pub incognito_data_dir: Option<std::path::PathBuf>,
    pub tabs: HashMap<u32, TabMeta>,
    pub active_id: Option<u32>,
    pub overlay: OverlayState,
    pub last_width: f64,
    pub last_height: f64,
    pub frame_inset: f64,
    pub last_maximized: Option<bool>,
    pub was_maximized_before_fs: bool,
    pub is_minimized: bool,
    pub armed_dock_tab: Option<ArmedDockTab>,
}

impl WindowTabs {
    pub fn new(
        window_label: String,
        chrome_label: String,
        is_incognito: bool,
        width: f64,
        height: f64,
    ) -> Self {
        Self {
            window_label,
            chrome_label,
            is_incognito,
            incognito_data_dir: None,
            tabs: HashMap::new(),
            active_id: None,
            overlay: OverlayState::default(),
            last_width: width,
            last_height: height,
            frame_inset: 0.0,
            last_maximized: None,
            was_maximized_before_fs: false,
            is_minimized: false,
            armed_dock_tab: None,
        }
    }

    pub fn snapshot(&self) -> LayoutSnapshot {
        LayoutSnapshot {
            window_label: self.window_label.clone(),
            chrome_label: self.chrome_label.clone(),
            overlay: self.overlay,
            active_id: self.active_id,
            width: self.last_width,
            height: self.last_height,
            frame_inset: self.frame_inset,
            incognito_data_dir: self.incognito_data_dir.clone(),
            tabs: self
                .tabs
                .values()
                .map(|t| (t.id, t.label.clone(), t.url == "kuro://newtab"))
                .collect(),
        }
    }
}

/// Creates a dedicated one-time disposable temp directory for an Incognito window so its
/// WebView2 profile/cache/cookies are completely isolated from the main browser and wiped on close.
pub fn make_ephemeral_incognito_dir(win_label: &str) -> std::path::PathBuf {
    let safe_lbl: String = win_label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let dir = std::env::temp_dir().join(format!(
        "kuro-incog-{}-{}-{}",
        std::process::id(),
        if safe_lbl.is_empty() { "session" } else { &safe_lbl },
        now_millis()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Schedules background removal of a disposable Incognito WebView2 directory with retries once
/// WebView2 processes release file locks after the Incognito window closes.
pub fn purge_ephemeral_incognito_dir_async(dir: std::path::PathBuf) {
    let name_ok = dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with("kuro-incog-"));
    if !name_ok {
        return;
    }
    tauri::async_runtime::spawn(async move {
        for delay_ms in [350u64, 900, 1800, 3500] {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            if !dir.exists() {
                break;
            }
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
        }
    });
}

/// Removes any leftover disposable `%TEMP%\kuro-incog-*` folders from prior crashed sessions.
pub fn sweep_stale_incognito_dirs() {
    let my_prefix = format!("kuro-incog-{}-", std::process::id());
    if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if name.starts_with("kuro-incog-") && !name.starts_with(&my_prefix) {
                        let _ = std::fs::remove_dir_all(&p);
                    }
                }
            }
        }
    }
}

/// Assigns a unique Windows AppUserModelID AND `System.AppUserModel.PreventPinning = true`
/// directly on an Incognito window's HWND via `SHGetPropertyStoreForWindow` so Windows NEVER
/// groups Incognito under the main Kuro taskbar icon and prevents pinning disposable sessions.
pub fn isolate_incognito_taskbar_window(win: &tauri::Window, win_label: &str) {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null_mut;

        #[repr(C)]
        #[derive(Copy, Clone)]
        struct Guid {
            d1: u32,
            d2: u16,
            d3: u16,
            d4: [u8; 8],
        }

        #[repr(C)]
        #[derive(Copy, Clone)]
        struct PropertyKey {
            fmtid: Guid,
            pid: u32,
        }

        #[repr(C)]
        struct PropVariant {
            vt: u16,
            r1: u16,
            r2: u16,
            r3: u16,
            val: usize,
            pad: usize,
        }

        #[repr(C)]
        struct IPropertyStoreVtbl {
            query_interface: usize,
            add_ref: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
            release: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
            get_count: usize,
            get_at: usize,
            get_value: usize,
            set_value: unsafe extern "system" fn(
                *mut core::ffi::c_void,
                *const PropertyKey,
                *const PropVariant,
            ) -> i32,
            commit: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32,
        }

        #[repr(C)]
        struct IPropertyStoreRaw {
            vtbl: *const IPropertyStoreVtbl,
        }

        #[link(name = "shell32")]
        extern "system" {
            fn SHGetPropertyStoreForWindow(
                hwnd: isize,
                riid: *const Guid,
                ppv: *mut *mut core::ffi::c_void,
            ) -> i32;
        }

        // IID_IPropertyStore = {886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99}
        const IID_IPROPERTY_STORE: Guid = Guid {
            d1: 0x886d_8eeb,
            d2: 0x8cf2,
            d3: 0x4446,
            d4: [0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99],
        };
        // FMTID_AppUserModel = {9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}
        const FMTID_AUMID: Guid = Guid {
            d1: 0x9f4c_2855,
            d2: 0x9f79,
            d3: 0x4b39,
            d4: [0xa8, 0xd0, 0xe1, 0xd4, 0x2d, 0xe1, 0xd5, 0xf3],
        };
        const PKEY_AUMID: PropertyKey = PropertyKey {
            fmtid: FMTID_AUMID,
            pid: 5,
        };
        const PKEY_PREVENT_PINNING: PropertyKey = PropertyKey {
            fmtid: FMTID_AUMID,
            pid: 9,
        };
        const VT_BOOL: u16 = 11;
        const VT_LPWSTR: u16 = 31;

        let Ok(hwnd) = win.hwnd() else {
            return;
        };
        let mut store_ptr: *mut core::ffi::c_void = null_mut();
        let hr = unsafe {
            SHGetPropertyStoreForWindow(hwnd.0 as isize, &IID_IPROPERTY_STORE, &mut store_ptr)
        };
        if hr < 0 || store_ptr.is_null() {
            return;
        }
        let aumid_str = format!("ov.fallen.kuro.incognito.{}.{}", std::process::id(), win_label);
        let wide: Vec<u16> = OsStr::new(&aumid_str)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let pv_aumid = PropVariant {
            vt: VT_LPWSTR,
            r1: 0,
            r2: 0,
            r3: 0,
            val: wide.as_ptr() as usize,
            pad: 0,
        };
        let pv_no_pin = PropVariant {
            vt: VT_BOOL,
            r1: 0,
            r2: 0,
            r3: 0,
            val: 0xFFFFusize, // VARIANT_TRUE (-1i16)
            pad: 0,
        };
        unsafe {
            let store = &*(store_ptr as *const IPropertyStoreRaw);
            let _ = ((*store.vtbl).set_value)(store_ptr, &PKEY_AUMID, &pv_aumid);
            let _ = ((*store.vtbl).set_value)(store_ptr, &PKEY_PREVENT_PINNING, &pv_no_pin);
            let _ = ((*store.vtbl).commit)(store_ptr);
            let _ = ((*store.vtbl).release)(store_ptr);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (win, win_label);
    }
}

pub struct TabManager {
    pub windows: HashMap<String, WindowTabs>,
    pub next_incognito_id: u32,
    pub next_window_id: u32,
}

impl TabManager {
    pub fn new() -> Self {
        let mut windows = HashMap::new();
        windows.insert(
            "main".to_string(),
            WindowTabs::new("main".to_string(), "chrome".to_string(), false, 1280.0, 800.0),
        );
        Self {
            windows,
            next_incognito_id: 1,
            next_window_id: 1,
        }
    }

    pub fn get_or_init_window(&mut self, window_label: &str) -> &mut WindowTabs {
        if !self.windows.contains_key(window_label) {
            let is_incognito = window_label.starts_with("incognito-");
            let chrome = chrome_webview_label(window_label);
            let (w, h) = if is_incognito { (1220.0, 760.0) } else { (1280.0, 800.0) };
            self.windows.insert(
                window_label.to_string(),
                WindowTabs::new(window_label.to_string(), chrome, is_incognito, w, h),
            );
        }
        self.windows.get_mut(window_label).expect("window exists")
    }
}

pub fn tab_webview_label(window_label: &str, tab_id: u32) -> String {
    if window_label == "main" {
        format!("tab-{}", tab_id)
    } else {
        format!("{}-tab-{}", window_label, tab_id)
    }
}

pub fn chrome_webview_label(window_label: &str) -> String {
    if window_label == "main" {
        "chrome".to_string()
    } else {
        format!("chrome-{}", window_label)
    }
}

pub fn normalize_url(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty()
        || s.eq_ignore_ascii_case("kuro://newtab")
        || s.eq_ignore_ascii_case("kuro.browser")
    {
        return "kuro://newtab".to_string();
    }
    let lower = s.to_ascii_lowercase();
    if lower == "about:blank"
        || lower.starts_with("about:blank#")
        || lower.starts_with("about:blank?")
    {
        return format!("about:blank{}", &s["about:blank".len()..]);
    }
    if lower.starts_with("blob:http://") || lower.starts_with("blob:https://") {
        return s.to_string();
    }
    if (s.len() >= 7 && s[..7].eq_ignore_ascii_case("http://"))
        || (s.len() >= 8 && s[..8].eq_ignore_ascii_case("https://"))
    {
        return s.to_string();
    }
    if s.contains('.') && !s.contains(' ') {
        return format!("https://{}", s);
    }
    let encoded: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
    format!("https://www.google.com/search?q={}", encoded)
}

fn compute_content_rect(
    overlay: OverlayState,
    frame_inset: f64,
    width: f64,
    height: f64,
) -> (f64, f64, f64, f64) {
    if overlay.video_fullscreen {
        return (0.0, 0.0, width.max(120.0), height.max(120.0));
    }
    let inset = frame_inset.max(0.0);
    let top = inset + TOP_BAR_HEIGHT + if overlay.find_open { FIND_BAR_HEIGHT } else { 0.0 };
    let right_inset = if overlay.drawer_open { DRAWER_WIDTH_INSET } else { 0.0 };
    let content_w = (width - inset * 2.0 - right_inset).max(200.0);
    let content_h = (height - top - inset).max(120.0);
    (inset, top, content_w, content_h)
}

pub fn apply_layout_snapshot(app: &AppHandle, snap: &LayoutSnapshot, width: f64, height: f64) {
    // Never shrink WebViews to 200x120 during Windows minimize (WM_SIZE 0x0): resizing a minimized
    // WebView triggers YouTube responsive re-mount (unpausing video) and Shorts scroll-snap to next reel!
    if width < 100.0 || height < 100.0 {
        return;
    }
    if let Some(win) = app.get_window(&snap.window_label) {
        if win.is_minimized().unwrap_or(false) {
            return;
        }
    }

    if snap.overlay.video_fullscreen {
        if let Some(chrome) = app.get_webview(&snap.chrome_label) {
            let _ = chrome.hide();
        }
        // Use exact physical monitor/window dimensions so DPI scaling (125%/150%) and taskbar
        // work-area height NEVER leave bottom or side black bars in fullscreen video!
        let (phys_w, phys_h) = app
            .get_window(&snap.window_label)
            .map(|win| {
                let inner = win.inner_size().ok();
                let mon = win.current_monitor().ok().flatten().map(|m| *m.size());
                let is_fs = win.is_fullscreen().unwrap_or(false);
                match (is_fs, inner, mon) {
                    (true, Some(i), Some(m)) => (i.width.max(m.width), i.height.max(m.height)),
                    (true, None, Some(m)) => (m.width, m.height),
                    (_, Some(i), _) if i.width > 120 && i.height > 120 => (i.width, i.height),
                    _ => {
                        let scale = win.scale_factor().unwrap_or(1.0);
                        ((width * scale).round() as u32, (height * scale).round() as u32)
                    }
                }
            })
            .unwrap_or((width.max(120.0) as u32, height.max(120.0) as u32));

        for (id, label, is_newtab) in &snap.tabs {
            if let Some(wv) = app.get_webview(label) {
                if Some(*id) == snap.active_id && !*is_newtab {
                    let _ = wv.set_position(PhysicalPosition::new(0i32, 0i32));
                    let _ = wv.set_size(PhysicalSize::new(phys_w.max(120), phys_h.max(120)));
                    let _ = wv.show();
                    if let Ok(mut vis) = visible_tab_labels().lock() {
                        vis.insert(label.clone());
                    }
                } else {
                    let was_vis = visible_tab_labels()
                        .lock()
                        .map(|mut vis| vis.remove(label))
                        .unwrap_or(true);
                    if was_vis {
                        let _ = wv.hide();
                    }
                }
            }
        }
        return;
    }

    if let Some(chrome) = app.get_webview(&snap.chrome_label) {
        let _ = chrome.set_position(LogicalPosition::new(0.0, 0.0));
        let _ = chrome.set_size(LogicalSize::new(width.max(120.0), height.max(120.0)));
        let _ = chrome.show();
        // Always keep the visible chrome top-bar WebView at NORMAL priority so tab dragging,
        // FLIP animations, hover feedback, and controls stay locked at 120-144 FPS even while
        // viewing a website (chrome only drops to LOW when the entire window is minimized).
        native_set_memory_low(&chrome, false);
    }

    let (pos_x, pos_y, content_w, content_h) =
        compute_content_rect(snap.overlay, snap.frame_inset, width, height);

    for (id, label, is_newtab) in &snap.tabs {
        if let Some(wv) = app.get_webview(label) {
            let should_show =
                !snap.overlay.popover_open && Some(*id) == snap.active_id && !*is_newtab;
            if should_show {
                native_resume_and_normal(&wv);
                let _ = wv.set_position(LogicalPosition::new(pos_x, pos_y));
                let _ = wv.set_size(LogicalSize::new(content_w, content_h));
                let _ = wv.show();
                if let Ok(mut vis) = visible_tab_labels().lock() {
                    vis.insert(label.clone());
                }
            } else {
                let was_vis = visible_tab_labels()
                    .lock()
                    .map(|mut vis| vis.remove(label))
                    .unwrap_or(true);
                if was_vis {
                    let _ = wv.hide();
                    native_set_memory_low(&wv, true);
                }
            }
        }
    }
}

/// Syncs layout using the window's live logical size (safe from async worker threads),
/// falling back to the cached dimensions in `snap`. Skips layout while minimized.
pub fn sync_window_layout(app: &AppHandle, snap: &LayoutSnapshot) {
    if let Some(win) = app.get_window(&snap.window_label) {
        if win.is_minimized().unwrap_or(false) {
            return;
        }
    }
    let (w, h) = app
        .get_window(&snap.window_label)
        .and_then(|win| {
            let scale = win.scale_factor().unwrap_or(1.0);
            win.inner_size().ok().and_then(|phys| {
                if phys.width < 100 || phys.height < 100 {
                    None
                } else {
                    let l = phys.to_logical::<f64>(scale);
                    Some((l.width, l.height))
                }
            })
        })
        .unwrap_or((snap.width, snap.height));
    apply_layout_snapshot(app, snap, w, h);
}

/// Uses WebView2 native GoBack / GoForward / Reload on Windows (much more reliable than JS eval).
pub fn native_nav_action(wv: &Webview, action: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        let act = action.to_string();
        wv.with_webview(move |platform_wv| {
            let controller = platform_wv.controller();
            if let Ok(core_wv) = unsafe { controller.CoreWebView2() } {
                match act.as_str() {
                    "back" => {
                        let _ = unsafe { core_wv.GoBack() };
                    }
                    "forward" => {
                        let _ = unsafe { core_wv.GoForward() };
                    }
                    "reload" => {
                        let _ = unsafe { core_wv.Reload() };
                    }
                    _ => {}
                }
            }
        })
        .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let js = match action {
            "back" => "window.history.back()",
            "forward" => "window.history.forward()",
            "reload" => "window.location.reload()",
            _ => return Ok(()),
        };
        wv.eval(js).map_err(|e| e.to_string())
    }
}

/// Mutes or unmutes audio natively on a WebView2 tab via `ICoreWebView2_8::SetIsMuted`.
pub fn native_set_muted(wv: &Webview, muted: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_8;
        use windows_core::Interface;

        wv.with_webview(move |platform_wv| {
            let controller = platform_wv.controller();
            if let Ok(core_wv) = unsafe { controller.CoreWebView2() } {
                if let Ok(wv8) = core_wv.cast::<ICoreWebView2_8>() {
                    let _ = unsafe { wv8.SetIsMuted(muted) };
                }
            }
        })
        .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (wv, muted);
        Ok(())
    }
}

/// Extracts live page title, URL, and readable body text from a child tab WebView2
/// using native `ICoreWebView2::ExecuteScript` (used for 1-click AI Chat tab context).
pub async fn extract_webview_context(
    wv: &Webview,
    fallback_url: String,
    fallback_title: String,
) -> TabContext {
    #[cfg(windows)]
    {
        use std::sync::Mutex;
        use webview2_com::ExecuteScriptCompletedHandler;
        use windows_core::HSTRING;

        const EXTRACT_JS: &str = r#"(function () {
            try {
                const body = document.body ? document.body.innerText : '';
                const clean = String(body || '').replace(/\s+/g, ' ').trim().slice(0, 12000);
                return { title: document.title || '', url: window.location.href || '', text: clean };
            } catch (_) {
                return { title: document.title || '', url: window.location.href || '', text: '' };
            }
        })()"#;

        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        let tx_cell = Arc::new(Mutex::new(Some(tx)));

        let ok = wv.with_webview(move |platform_wv| {
            let controller = platform_wv.controller();
            let Ok(core_wv) = (unsafe { controller.CoreWebView2() }) else {
                return;
            };
            let script_h = HSTRING::from(EXTRACT_JS);
            let tx_cb = tx_cell.clone();
            let handler = ExecuteScriptCompletedHandler::create(Box::new(move |hr, res_str| {
                let raw = if hr.is_ok() { res_str } else { String::new() };
                if let Ok(mut guard) = tx_cb.lock() {
                    if let Some(sender) = guard.take() {
                        let _ = sender.send(raw);
                    }
                }
                Ok(())
            }));
            let _ = unsafe { core_wv.ExecuteScript(&script_h, &handler) };
        });

        if ok.is_ok() {
            if let Ok(Ok(raw)) =
                tokio::time::timeout(std::time::Duration::from_secs(3), rx).await
            {
                if let Ok(ctx) = serde_json::from_str::<TabContext>(&raw) {
                    return TabContext {
                        url: if ctx.url.is_empty() { fallback_url } else { ctx.url },
                        title: if ctx.title.is_empty() {
                            fallback_title
                        } else {
                            ctx.title
                        },
                        text: ctx.text,
                    };
                }
                if let Ok(inner_str) = serde_json::from_str::<String>(&raw) {
                    if let Ok(ctx) = serde_json::from_str::<TabContext>(&inner_str) {
                        return TabContext {
                            url: if ctx.url.is_empty() { fallback_url } else { ctx.url },
                            title: if ctx.title.is_empty() {
                                fallback_title
                            } else {
                                ctx.title
                            },
                            text: ctx.text,
                        };
                    }
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = wv;
    }

    TabContext {
        url: fallback_url,
        title: fallback_title,
        text: String::new(),
    }
}

fn is_auth_or_popup_url(url: &Url) -> bool {
    let host = url.host_str().unwrap_or("").to_lowercase();
    let path = url.path().to_lowercase();
    host.contains("accounts.google.")
        || host.contains("login.microsoftonline.")
        || host.contains("appleid.apple.")
        || host.contains("oauth")
        || path.contains("/oauth")
        || path.contains("/authorize")
        || path.contains("/signin")
}

/// Returns true for `about:blank` (including fragments/queries) and `blob:http(s)://...` popups.
/// Video players, streaming embeds, print previews, and dynamic OAuth flows call
/// `const w = window.open('about:blank')` (or `window.open('')`) and immediately write
/// `w.location.href = videoUrl` or `w.document.write(...)` — they REQUIRE a live opener-linked
/// popup window (`NewWindowResponse::Allow`), otherwise `window.open` returns `null` and fails.
pub fn is_blank_or_blob_popup_url(url: &Url) -> bool {
    let raw = url.as_str();
    let lower = raw.to_ascii_lowercase();
    if lower == "about:blank"
        || lower.starts_with("about:blank#")
        || lower.starts_with("about:blank?")
    {
        return true;
    }
    if url.scheme().eq_ignore_ascii_case("blob") {
        let inner = &raw[5..];
        if let Ok(parsed_inner) = Url::parse(inner) {
            let s = parsed_inner.scheme();
            return (s == "http" || s == "https")
                && parsed_inner.host_str().is_some_and(|h| !h.is_empty());
        }
    }
    false
}

pub fn is_likely_download_url(url: &Url) -> bool {
    let path = url.path().to_lowercase();
    let query = url.query().unwrap_or("").to_lowercase();
    let host = url.host_str().unwrap_or("").to_lowercase();

    const EXTENSIONS: &[&str] = &[
        ".exe", ".msi", ".msix", ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz",
        ".iso", ".dmg", ".pkg", ".deb", ".rpm", ".apk", ".appimage", ".bin", ".torrent",
    ];
    if EXTENSIONS.iter().any(|ext| path.ends_with(ext)) {
        return true;
    }
    if path.contains("/releases/download/")
        || host.contains("objects.githubusercontent.com")
        || host.starts_with("dl.google.com")
        || query.contains("response-content-disposition=attachment")
        || query.contains("download=1")
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub fn open_or_navigate_site(
    app: &AppHandle,
    snap: &LayoutSnapshot,
    is_incognito: bool,
    tab_id: u32,
    label: &str,
    url_str: &str,
    zoom: f64,
    navigate_existing: bool,
) -> Result<(), String> {
    hardening::validate_webview_navigation_url(url_str)?;
    let st_ref = app.state::<AppState>();
    let enforce_https = st_ref.https_only.load(Ordering::Relaxed)
        || st_ref.lockdown_mode.load(Ordering::Relaxed);
    let safe_url_str = hardening::upgrade_to_https_if_needed(url_str, enforce_https);
    let parsed = Url::parse(&safe_url_str).map_err(|e| e.to_string())?;

    if let Some(wv) = app.get_webview(label) {
        if navigate_existing {
            wv.navigate(parsed).map_err(|e| e.to_string())?;
            let _ = wv.set_zoom(zoom);
        } else if (zoom - 1.0).abs() > 0.001 {
            let _ = wv.set_zoom(zoom);
        }
        sync_window_layout(app, snap);
        return Ok(());
    }

    let window = app
        .get_window(&snap.window_label)
        .ok_or_else(|| format!("window '{}' missing", snap.window_label))?;
    let scale = window.scale_factor().unwrap_or(1.0);
    let size = window
        .inner_size()
        .map(|s| s.to_logical::<f64>(scale))
        .unwrap_or_else(|_| LogicalSize::new(snap.width, snap.height));
    let (pos_x, pos_y, content_w, content_h) =
        compute_content_rect(snap.overlay, snap.frame_inset, size.width, size.height);

    let nav_app = app.clone();
    let nav_win = snap.window_label.clone();
    let nav_chrome = snap.chrome_label.clone();

    let title_app = app.clone();
    let title_win = snap.window_label.clone();
    let title_chrome = snap.chrome_label.clone();

    let load_app = app.clone();
    let load_win = snap.window_label.clone();
    let load_chrome = snap.chrome_label.clone();

    let new_win_app = app.clone();
    let new_win_chrome = snap.chrome_label.clone();
    let new_win_cur_tab = label.to_string();

    let adblock_on = app.state::<AppState>().adblock.is_enabled();
    let mono_google = app.state::<AppState>().mono_google.load(Ordering::Relaxed);
    let force_dark = app
        .state::<AppState>()
        .force_dark_sites
        .load(Ordering::Relaxed);
    let privacy_shield = app
        .state::<AppState>()
        .privacy_shield
        .load(Ordering::Relaxed);
    let lockdown_mode = app
        .state::<AppState>()
        .lockdown_mode
        .load(Ordering::Relaxed);
    let active_proxy = app
        .state::<AppState>()
        .active_proxy
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let app_data_dir = app.state::<AppState>().app_data_dir.clone();

    let mut builder = WebviewBuilder::new(label, WebviewUrl::External(parsed))
        .background_color(Color(5, 5, 7, 255))
        .additional_browser_args(KURO_WEBVIEW2_ARGS)
        .disable_drag_drop_handler()
        .incognito(is_incognito)
        .on_navigation(move |nav_url| {
            let url_s = nav_url.to_string();
            if let Err(reason) = hardening::validate_webview_navigation_url(&url_s) {
                if !is_incognito {
                    if let Ok(conn) = nav_app.state::<AppState>().db.lock() {
                        storage::log_security_event(
                            &conn,
                            "critical",
                            "exploit",
                            &format!("Заблокирован переход: {} ({})", url_s, reason),
                        );
                    }
                }
                return false;
            }
            if url_s.eq_ignore_ascii_case("about:srcdoc") {
                return true;
            }
            if let Ok(mut mgr) = nav_app.state::<AppState>().tabs.lock() {
                if let Some(ws) = mgr.windows.get_mut(&nav_win) {
                    if let Some(t) = ws.tabs.get_mut(&tab_id) {
                        t.url = url_s.clone();
                    }
                }
            }
            let _ = nav_app.emit_to(
                &nav_chrome,
                "kuro-tab-update",
                TabUpdatePayload {
                    tab_id,
                    url: Some(url_s),
                    title: None,
                    favicon: None,
                    loading: None,
                    can_go_back: None,
                    can_go_forward: None,
                },
            );
            true
        })
        .on_document_title_changed(move |_wv, new_title| {
            let mut current_url = String::new();
            if let Ok(mut mgr) = title_app.state::<AppState>().tabs.lock() {
                if let Some(ws) = mgr.windows.get_mut(&title_win) {
                    if let Some(t) = ws.tabs.get_mut(&tab_id) {
                        t.title = new_title.clone();
                        current_url = t.url.clone();
                    }
                }
            }
            if !is_incognito && !current_url.is_empty() && !new_title.is_empty() {
                if let Ok(conn) = title_app.state::<AppState>().db.lock() {
                    storage::update_latest_history_title(&conn, &current_url, &new_title);
                }
            }
            let _ = title_app.emit_to(
                &title_chrome,
                "kuro-tab-update",
                TabUpdatePayload {
                    tab_id,
                    url: None,
                    title: Some(new_title),
                    favicon: None,
                    loading: None,
                    can_go_back: None,
                    can_go_forward: None,
                },
            );
        })
        .on_page_load(move |wv, payload| {
            let is_started = matches!(payload.event(), PageLoadEvent::Started);
            let loaded_url = payload.url().to_string();
            let mut title_for_hist = loaded_url.clone();
            let mut should_record = false;
            let mut domain_changed_for_zoom = false;

            // Lightweight sync ONLY when needed (Google Search or Force-Dark), avoiding 25KB eval on every page load
            if !is_started && loaded_url.starts_with("http") {
                let st = load_app.state::<AppState>();
                let mg = st.mono_google.load(Ordering::Relaxed);
                let fd = st.force_dark_sites.load(Ordering::Relaxed);
                if (mg && theme_inject::is_google_search_url(&loaded_url)) || fd {
                    let js = theme_inject::build_fast_theme_sync_js(mg, fd);
                    let _ = wv.eval(&js);
                }
            }

            if let Ok(mut mgr) = load_app.state::<AppState>().tabs.lock() {
                if let Some(ws) = mgr.windows.get_mut(&load_win) {
                    if let Some(t) = ws.tabs.get_mut(&tab_id) {
                        let next_dom = storage::extract_domain_from_url(&loaded_url);
                        if !is_started && next_dom.is_some() && next_dom != t.last_zoom_domain {
                            domain_changed_for_zoom = true;
                            t.last_zoom_domain = next_dom;
                        }
                        if !loaded_url.is_empty() && !loaded_url.starts_with("about:") {
                            t.url = loaded_url.clone();
                        }
                        if !is_started
                            && !is_incognito
                            && !loaded_url.starts_with("about:")
                            && !loaded_url.starts_with("kuro://")
                            && t.last_history_url != loaded_url
                        {
                            t.last_history_url = loaded_url.clone();
                            title_for_hist = if t.title.is_empty() {
                                loaded_url.clone()
                            } else {
                                t.title.clone()
                            };
                            should_record = true;
                        }
                    }
                }
            }

            if domain_changed_for_zoom && !is_incognito {
                let saved_zoom = load_app
                    .state::<AppState>()
                    .db
                    .lock()
                    .ok()
                    .and_then(|conn| storage::get_site_zoom(&conn, &loaded_url))
                    .unwrap_or(1.0);
                if let Ok(mut mgr) = load_app.state::<AppState>().tabs.lock() {
                    if let Some(ws) = mgr.windows.get_mut(&load_win) {
                        if let Some(t) = ws.tabs.get_mut(&tab_id) {
                            t.zoom = saved_zoom;
                        }
                    }
                }
                let _ = wv.set_zoom(saved_zoom);
            }

            if should_record {
                if let Ok(conn) = load_app.state::<AppState>().db.lock() {
                    storage::add_history(&conn, &loaded_url, &title_for_hist);
                }
            }

            let _ = load_app.emit_to(
                &load_chrome,
                "kuro-tab-update",
                TabUpdatePayload {
                    tab_id,
                    url: if loaded_url.starts_with("http") {
                        Some(loaded_url)
                    } else {
                        None
                    },
                    title: None,
                    favicon: None,
                    loading: Some(is_started),
                    can_go_back: None,
                    can_go_forward: None,
                },
            );
        })
        .on_new_window(move |url, _features| {
            if let Err(reason) = hardening::validate_webview_navigation_url(url.as_str()) {
                if !is_incognito {
                    if let Ok(conn) = new_win_app.state::<AppState>().db.lock() {
                        storage::log_security_event(
                            &conn,
                            "critical",
                            "exploit",
                            &format!("Заблокировано всплывающее окно: {} ({})", url, reason),
                        );
                    }
                }
                return NewWindowResponse::Deny;
            }
            // Allow native opener-linked popups for OAuth sign-in flows, `about:blank`
            // (used by video players / embeds that open `about:blank` and then set
            // `w.location.href` or `w.document.write`), and `blob:http(s)` media/PDF popouts;
            // route regular target="_blank" web links into hooked Kuro tabs.
            if is_auth_or_popup_url(&url) || is_blank_or_blob_popup_url(&url) {
                return NewWindowResponse::Allow;
            }
            // Download links with target="_blank" must NEVER spawn a blank new tab:
            // navigating the current already-hooked WebView2 triggers DownloadStarting in-place!
            if is_likely_download_url(&url) {
                if let Some(cur_wv) = new_win_app.get_webview(&new_win_cur_tab) {
                    let _ = cur_wv.navigate(url);
                }
                return NewWindowResponse::Deny;
            }
            let _ = new_win_app.emit_to(
                &new_win_chrome,
                "kuro-open-tab",
                OpenTabPayload {
                    url: url.to_string(),
                },
            );
            NewWindowResponse::Deny
        });

    builder = builder
        .initialization_script(CHILD_MOUSE_NAV_GUARD_SCRIPT)
        .initialization_script(theme_inject::build_theme_init_script(
            mono_google,
            force_dark,
        ));

    let shield_js = hardening::build_privacy_shield_script(privacy_shield, lockdown_mode);
    if !shield_js.is_empty() {
        builder = builder.initialization_script(shield_js);
    }

    if adblock_on || lockdown_mode {
        builder = builder.initialization_script(YOUTUBE_COSMETIC_SCRIPT);
    }

    if is_incognito {
        if let Some(ref incog_dir) = snap.incognito_data_dir {
            let _ = std::fs::create_dir_all(incog_dir);
            if let Some(ref prof) = active_proxy {
                if let Ok(p_url) = proxy::build_webview_proxy_url(prof) {
                    let p_dir = incog_dir.join(format!("proxy-{}", prof.id));
                    let _ = std::fs::create_dir_all(&p_dir);
                    builder = builder.proxy_url(p_url).data_directory(p_dir);
                } else {
                    builder = builder.data_directory(incog_dir.clone());
                }
            } else {
                builder = builder.data_directory(incog_dir.clone());
            }
        }
    } else if let Some(ref prof) = active_proxy {
        if let Ok(p_url) = proxy::build_webview_proxy_url(prof) {
            let p_dir = proxy::proxy_profile_data_dir(&app_data_dir, prof.id);
            let _ = std::fs::create_dir_all(&p_dir);
            builder = builder.proxy_url(p_url).data_directory(p_dir);
        }
    }

    let wv = window
        .add_child(
            builder,
            LogicalPosition::new(pos_x, pos_y),
            LogicalSize::new(content_w, content_h),
        )
        .map_err(|e| e.to_string())?;

    if let Ok(mut vis) = visible_tab_labels().lock() {
        vis.insert(label.to_string());
    }

    if (zoom - 1.0).abs() > 0.001 {
        let _ = wv.set_zoom(zoom);
    }

    apply_layout_snapshot(app, snap, size.width, size.height);

    #[cfg(windows)]
    attach_webview2_hooks(
        app,
        &wv,
        snap.window_label.clone(),
        snap.chrome_label.clone(),
        tab_id,
        label.to_string(),
    );

    Ok(())
}

/// Applies `#050507` default background and `PreferredColorScheme::Dark` directly on a WebView2
/// profile/controller (called on `chrome` during setup so the shared WebView2 profile is already Dark
/// before the very first child tab is created).
pub fn apply_webview2_dark_profile(wv: &Webview) {
    #[cfg(windows)]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2Controller2, ICoreWebView2Controller4, ICoreWebView2_13,
            COREWEBVIEW2_COLOR, COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK,
        };
        use windows_core::Interface;

        let _ = wv.with_webview(|platform_wv| {
            let controller = platform_wv.controller();
            if let Ok(ctrl2) = controller.cast::<ICoreWebView2Controller2>() {
                let _ = unsafe {
                    ctrl2.SetDefaultBackgroundColor(COREWEBVIEW2_COLOR {
                        A: 255,
                        R: 5,
                        G: 5,
                        B: 7,
                    })
                };
            }
            if let Ok(ctrl4) = controller.cast::<ICoreWebView2Controller4>() {
                let _ = unsafe { ctrl4.SetAllowExternalDrop(true) };
            }
            if let Ok(core_wv) = unsafe { controller.CoreWebView2() } {
                if let Ok(wv13) = core_wv.cast::<ICoreWebView2_13>() {
                    if let Ok(profile) = unsafe { wv13.Profile() } {
                        let _ = unsafe {
                            profile.SetPreferredColorScheme(
                                COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK,
                            )
                        };
                    }
                }
            }
        });
    }
    #[cfg(not(windows))]
    {
        let _ = wv;
    }
}

#[cfg(windows)]
extern "system" {
    fn GetKeyState(n_virt_key: i32) -> i16;
}

#[cfg(windows)]
fn key_down(vk: i32) -> bool {
    unsafe { GetKeyState(vk) < 0 }
}

#[cfg(windows)]
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(windows)]
fn attach_webview2_hooks(
    app: &AppHandle,
    wv: &Webview,
    window_label: String,
    chrome_label: String,
    tab_id: u32,
    tab_label: String,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Controller2, ICoreWebView2Controller4, ICoreWebView2Settings8,
        ICoreWebView2_13, ICoreWebView2_15, ICoreWebView2_4, ICoreWebView2_8, COREWEBVIEW2_COLOR,
        COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED, COREWEBVIEW2_DOWNLOAD_STATE_INTERRUPTED,
        COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS, COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN, COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN,
        COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST,
    };
    use webview2_com::{
        AcceleratorKeyPressedEventHandler, BytesReceivedChangedEventHandler,
        ContainsFullScreenElementChangedEventHandler, DownloadStartingEventHandler,
        FaviconChangedEventHandler, HistoryChangedEventHandler, StateChangedEventHandler,
        WebResourceRequestedEventHandler,
    };
    use windows_core::{w, Interface, BOOL, PWSTR};

    let app_for_hooks = app.clone();

    let _ = wv.with_webview(move |platform_wv| {
        let controller = platform_wv.controller();
        let environment = platform_wv.environment();
        let Ok(core_wv) = (unsafe { controller.CoreWebView2() }) else {
            return;
        };

        // 0. Zero White Flash (#050507) + Native Dark PreferredColorScheme + Native HTML5 File Drop
        if let Ok(ctrl2) = controller.cast::<ICoreWebView2Controller2>() {
            let _ = unsafe {
                ctrl2.SetDefaultBackgroundColor(COREWEBVIEW2_COLOR {
                    A: 255,
                    R: 5,
                    G: 5,
                    B: 7,
                })
            };
        }
        if let Ok(ctrl4) = controller.cast::<ICoreWebView2Controller4>() {
            let _ = unsafe { ctrl4.SetAllowExternalDrop(true) };
        }
        if let Ok(wv13) = core_wv.cast::<ICoreWebView2_13>() {
            if let Ok(profile) = unsafe { wv13.Profile() } {
                let _ = unsafe {
                    profile.SetPreferredColorScheme(COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK)
                };
            }
        }
        // Harden WebView2 child web tab runtime against host-object / IPC / status-bar exploits
        if let Ok(settings) = unsafe { core_wv.Settings() } {
            let _ = unsafe { settings.SetAreHostObjectsAllowed(false) };
            let _ = unsafe { settings.SetIsWebMessageEnabled(false) };
            let _ = unsafe { settings.SetIsStatusBarEnabled(false) };
            // Disable silent Edge SmartScreen drops on .msi/.exe (Kuro Guard runs SHA-256 + VirusTotal v3 + AI)
            if let Ok(s8) = settings.cast::<ICoreWebView2Settings8>() {
                let _ = unsafe { s8.SetIsReputationCheckingRequired(false) };
            }
        }
        // Preserve per-tab mute state if tab was woken from sleep or navigated
        let is_muted = app_for_hooks
            .state::<AppState>()
            .tabs
            .lock()
            .ok()
            .and_then(|mgr| {
                mgr.windows
                    .get(&window_label)
                    .and_then(|ws| ws.tabs.get(&tab_id).map(|t| t.muted))
            })
            .unwrap_or(false);
        if is_muted {
            if let Ok(wv8) = core_wv.cast::<ICoreWebView2_8>() {
                let _ = unsafe { wv8.SetIsMuted(true) };
            }
        }

        // 1. HTML5 Video Fullscreen handler (YouTube / Anime / Twitch / Netflix)
        {
            let fs_app = app_for_hooks.clone();
            let fs_win = window_label.clone();
            let fs_chrome = chrome_label.clone();
            let mut token = 0i64;
            let handler = ContainsFullScreenElementChangedEventHandler::create(Box::new(
                move |sender, _| {
                    let Some(wv_inner) = sender else {
                        return Ok(());
                    };
                    let mut is_fs = BOOL(0);
                    if unsafe { wv_inner.ContainsFullScreenElement(&mut is_fs) }.is_err() {
                        return Ok(());
                    }
                    let entering_fs = is_fs.as_bool();

                    let was_max_now = fs_app
                        .get_window(&fs_win)
                        .and_then(|w| w.is_maximized().ok())
                        .unwrap_or(false);

                    let (snap, restore_maximized) =
                        if let Ok(mut mgr) = fs_app.state::<AppState>().tabs.lock() {
                            if let Some(ws) = mgr.windows.get_mut(&fs_win) {
                                ws.overlay.video_fullscreen = entering_fs;
                                if entering_fs {
                                    ws.was_maximized_before_fs = was_max_now;
                                    ws.overlay.popover_open = false;
                                    ws.frame_inset = 0.0;
                                    (Some(ws.snapshot()), false)
                                } else {
                                    let restore = ws.was_maximized_before_fs;
                                    ws.was_maximized_before_fs = false;
                                    (Some(ws.snapshot()), restore)
                                }
                            } else {
                                (None, false)
                            }
                        } else {
                            (None, false)
                        };

                    if entering_fs {
                        downloads::hide_downloads_popup(&fs_app);
                    }

                    if let Some(win) = fs_app.get_window(&fs_win) {
                        if entering_fs {
                            // Unmaximize borderless window first so Win32 set_fullscreen covers the
                            // full monitor (including taskbar area) with zero bottom/side black bars!
                            if was_max_now {
                                let _ = win.unmaximize();
                            }
                            let _ = win.set_fullscreen(true);
                        } else {
                            let _ = win.set_fullscreen(false);
                            if restore_maximized {
                                let _ = win.maximize();
                            }
                        }
                    }

                    if let Some(s) = snap {
                        sync_window_layout(&fs_app, &s);
                    }

                    // Re-sync after Win32 DWM settles fullscreen/maximize bounds asynchronously
                    let settle_app = fs_app.clone();
                    let settle_win = fs_win.clone();
                    tauri::async_runtime::spawn(async move {
                        for delay_ms in [45u64, 150u64] {
                            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                            let live_snap = settle_app
                                .state::<AppState>()
                                .tabs
                                .lock()
                                .ok()
                                .and_then(|mgr| mgr.windows.get(&settle_win).map(|ws| ws.snapshot()));
                            if let Some(ls) = live_snap {
                                sync_window_layout(&settle_app, &ls);
                            }
                        }
                    });

                    let _ = fs_app.emit_to(
                        &fs_chrome,
                        "kuro-fullscreen-changed",
                        FullscreenPayload {
                            fullscreen: entering_fs,
                        },
                    );
                    Ok(())
                },
            ));
            let _ = unsafe { core_wv.add_ContainsFullScreenElementChanged(&handler, &mut token) };
        }

        // 2. Native HistoryChanged handler (CanGoBack / CanGoForward + live SPA URL sync for Gemini/Shorts/ChatGPT)
        {
            let hist_app = app_for_hooks.clone();
            let hist_win = window_label.clone();
            let hist_chrome = chrome_label.clone();
            let hist_is_incog = window_label.starts_with("incognito-");
            let mut token = 0i64;
            let handler = HistoryChangedEventHandler::create(Box::new(move |sender, _| {
                if let Some(wv_inner) = sender {
                    let mut can_back = BOOL(0);
                    let mut can_fwd = BOOL(0);
                    let _ = unsafe { wv_inner.CanGoBack(&mut can_back) };
                    let _ = unsafe { wv_inner.CanGoForward(&mut can_fwd) };

                    let mut src_pwstr = PWSTR::null();
                    let live_url = if unsafe { wv_inner.Source(&mut src_pwstr) }.is_ok() {
                        webview2_com::take_pwstr(src_pwstr)
                    } else {
                        String::new()
                    };

                    let mut updated_url: Option<String> = None;
                    let mut should_record_hist = false;
                    let mut title_for_hist = String::new();

                    if (live_url.starts_with("http://") || live_url.starts_with("https://"))
                        && hardening::validate_webview_navigation_url(&live_url).is_ok()
                    {
                        if let Ok(mut mgr) = hist_app.state::<AppState>().tabs.lock() {
                            if let Some(ws) = mgr.windows.get_mut(&hist_win) {
                                if let Some(t) = ws.tabs.get_mut(&tab_id) {
                                    if t.url != live_url {
                                        t.url = live_url.clone();
                                        updated_url = Some(live_url.clone());
                                        if !hist_is_incog && t.last_history_url != live_url {
                                            t.last_history_url = live_url.clone();
                                            title_for_hist = if t.title.is_empty() {
                                                live_url.clone()
                                            } else {
                                                t.title.clone()
                                            };
                                            should_record_hist = true;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if should_record_hist {
                        if let Ok(conn) = hist_app.state::<AppState>().db.lock() {
                            storage::add_history(&conn, &live_url, &title_for_hist);
                        }
                    }

                    let _ = hist_app.emit_to(
                        &hist_chrome,
                        "kuro-tab-update",
                        TabUpdatePayload {
                            tab_id,
                            url: updated_url,
                            title: None,
                            favicon: None,
                            loading: None,
                            can_go_back: Some(can_back.as_bool()),
                            can_go_forward: Some(can_fwd.as_bool()),
                        },
                    );
                }
                Ok(())
            }));
            let _ = unsafe { core_wv.add_HistoryChanged(&handler, &mut token) };
        }

        // 3. Native FaviconChanged handler (ICoreWebView2_15)
        if let Ok(wv15) = core_wv.cast::<ICoreWebView2_15>() {
            let fav_app = app_for_hooks.clone();
            let fav_win = window_label.clone();
            let fav_chrome = chrome_label.clone();
            let mut token = 0i64;
            let handler = FaviconChangedEventHandler::create(Box::new(move |sender, _| {
                if let Some(wv_inner) = sender {
                    if let Ok(wv15_inner) = wv_inner.cast::<ICoreWebView2_15>() {
                        let mut pwstr = PWSTR::null();
                        if unsafe { wv15_inner.FaviconUri(&mut pwstr) }.is_ok() {
                            let uri = webview2_com::take_pwstr(pwstr);
                            if !uri.is_empty() {
                                if let Ok(mut mgr) = fav_app.state::<AppState>().tabs.lock() {
                                    if let Some(ws) = mgr.windows.get_mut(&fav_win) {
                                        if let Some(t) = ws.tabs.get_mut(&tab_id) {
                                            t.favicon = uri.clone();
                                        }
                                    }
                                }
                                let _ = fav_app.emit_to(
                                    &fav_chrome,
                                    "kuro-tab-update",
                                    TabUpdatePayload {
                                        tab_id,
                                        url: None,
                                        title: None,
                                        favicon: Some(uri),
                                        loading: None,
                                        can_go_back: None,
                                        can_go_forward: None,
                                    },
                                );
                            }
                        }
                    }
                }
                Ok(())
            }));
            let _ = unsafe { wv15.add_FaviconChanged(&handler, &mut token) };
        }

        // 4. Native AdBlock hook via WebResourceRequested (adblock-rust)
        {
            let _ = unsafe {
                core_wv.AddWebResourceRequestedFilter(w!("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
            };
            let ab_app = app_for_hooks.clone();
            let ab_env = environment.clone();
            let ab_win_is_incog = window_label.starts_with("incognito-");
            let last_emit_ms = Arc::new(AtomicU64::new(0));
            let mut token = 0i64;

            let handler = WebResourceRequestedEventHandler::create(Box::new(move |sender, args| {
                let Some(args) = args else {
                    return Ok(());
                };
                if !ab_app.state::<AppState>().adblock.is_enabled() {
                    return Ok(());
                }

                let mut ctx = COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL;
                if unsafe { args.ResourceContext(&mut ctx) }.is_err() {
                    return Ok(());
                }
                if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT {
                    return Ok(());
                }

                let Ok(req) = (unsafe { args.Request() }) else {
                    return Ok(());
                };
                let mut req_uri_pwstr = PWSTR::null();
                if unsafe { req.Uri(&mut req_uri_pwstr) }.is_err() {
                    return Ok(());
                }
                let req_url = webview2_com::take_pwstr(req_uri_pwstr);
                if req_url.is_empty()
                    || req_url.starts_with("data:")
                    || req_url.starts_with("blob:")
                    || req_url.starts_with("about:")
                    || req_url.starts_with("tauri:")
                    || req_url.starts_with("kuro-media:")
                {
                    return Ok(());
                }

                let source_url = sender
                    .and_then(|wv_s| {
                        let mut src_pwstr = PWSTR::null();
                        unsafe { wv_s.Source(&mut src_pwstr) }
                            .ok()
                            .map(|_| webview2_com::take_pwstr(src_pwstr))
                    })
                    .unwrap_or_default();

                let rtype = match ctx {
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET => "stylesheet",
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE => "image",
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA => "media",
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT => "font",
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT => "script",
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST
                    | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH => "xmlhttprequest",
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET => "websocket",
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING => "ping",
                    _ => "other",
                };

                if ab_app
                    .state::<AppState>()
                    .adblock
                    .should_block(&req_url, &source_url, rtype)
                {
                    if let Ok(resp) = unsafe {
                        ab_env.CreateWebResourceResponse(
                            None,
                            403,
                            w!("Blocked"),
                            w!("Content-Type: text/plain\r\n"),
                        )
                    } {
                        let _ = unsafe { args.SetResponse(&resp) };
                    }

                    if !ab_win_is_incog {
                        let now = now_millis();
                        let prev = last_emit_ms.load(Ordering::Relaxed);
                        if now.saturating_sub(prev) >= 350 {
                            last_emit_ms.store(now, Ordering::Relaxed);
                            let total = ab_app.state::<AppState>().adblock.blocked_total();
                            let _ = ab_app.emit(
                                "kuro-adblock-count",
                                AdblockCountPayload {
                                    blocked_total: total,
                                },
                            );
                        }
                    }
                }

                Ok(())
            }));
            let _ = unsafe { core_wv.add_WebResourceRequested(&handler, &mut token) };
        }

        // 5. Native Download Interception + SHA-256 + VirusTotal + AI Guard (ICoreWebView2_4)
        if let Ok(wv4) = core_wv.cast::<ICoreWebView2_4>() {
            let dl_app = app_for_hooks.clone();
            let dl_win = window_label.clone();
            let dl_chrome = chrome_label.clone();
            let dl_tab_label = tab_label.clone();
            let mut token = 0i64;
            let handler = DownloadStartingEventHandler::create(Box::new(move |sender, args| {
                let Some(args) = args else {
                    return Ok(());
                };
                let _ = unsafe { args.SetHandled(true) };

                let Ok(op) = (unsafe { args.DownloadOperation() }) else {
                    return Ok(());
                };

                let mut uri_pwstr = PWSTR::null();
                let dl_url = if unsafe { op.Uri(&mut uri_pwstr) }.is_ok() {
                    webview2_com::take_pwstr(uri_pwstr)
                } else {
                    String::new()
                };

                let mut path_pwstr = PWSTR::null();
                let result_path = if unsafe { args.ResultFilePath(&mut path_pwstr) }.is_ok() {
                    webview2_com::take_pwstr(path_pwstr)
                } else {
                    let mut op_path_pwstr = PWSTR::null();
                    if unsafe { op.ResultFilePath(&mut op_path_pwstr) }.is_ok() {
                        webview2_com::take_pwstr(op_path_pwstr)
                    } else {
                        String::new()
                    }
                };

                let filename = Path::new(&result_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("download")
                    .to_string();

                // Disposable Incognito isolation: NEVER insert into kuro.db or broadcast to main,
                // but still emit live in-memory progress & completion strictly to THIS Incognito chrome!
                if dl_win.starts_with("incognito-") {
                    static INCOG_DL_SEQ: AtomicU64 = AtomicU64::new(900_000);
                    let incog_id = INCOG_DL_SEQ.fetch_add(1, Ordering::Relaxed) as i64;
                    let mut tot = 0i64;
                    let _ = unsafe { op.TotalBytesToReceive(&mut tot) };
                    let emit_incog = |app_h: &AppHandle, ch: &str, state_s: &str, recv: i64, total: i64| {
                        let _ = app_h.emit_to(
                            ch,
                            "kuro-incognito-download-update",
                            serde_json::json!({
                                "id": incog_id,
                                "url": "",
                                "filename": filename,
                                "save_path": result_path,
                                "received_bytes": recv.max(0),
                                "total_bytes": total.max(0),
                                "state": state_s,
                                "vt_status": "clean",
                                "vt_malicious": 0,
                                "vt_summary": "Инкогнито (без записи в историю)",
                                "speed_bps": 0,
                                "eta_secs": 0
                            }),
                        );
                    };
                    emit_incog(&dl_app, &dl_chrome, "in_progress", 0, tot);
                    let i_app_b = dl_app.clone();
                    let i_ch_b = dl_chrome.clone();
                    let i_fn_b = filename.clone();
                    let i_rp_b = result_path.clone();
                    let mut bt = 0i64;
                    let bh = BytesReceivedChangedEventHandler::create(Box::new(move |s, _| {
                        if let Some(op_i) = s {
                            let (mut r, mut t) = (0i64, 0i64);
                            let _ = unsafe { op_i.BytesReceived(&mut r) };
                            let _ = unsafe { op_i.TotalBytesToReceive(&mut t) };
                            let _ = i_app_b.emit_to(&i_ch_b, "kuro-incognito-download-update", serde_json::json!({
                                "id": incog_id, "url": "", "filename": i_fn_b, "save_path": i_rp_b,
                                "received_bytes": r.max(0), "total_bytes": t.max(0),
                                "state": "in_progress", "vt_status": "clean", "vt_malicious": 0,
                                "vt_summary": "Инкогнито", "speed_bps": 0, "eta_secs": 0
                            }));
                        }
                        Ok(())
                    }));
                    let _ = unsafe { op.add_BytesReceivedChanged(&bh, &mut bt) };

                    let i_app_s = dl_app.clone();
                    let i_ch_s = dl_chrome.clone();
                    let i_fn_s = filename.clone();
                    let i_rp_s = result_path.clone();
                    let mut st_tok = 0i64;
                    let sh = StateChangedEventHandler::create(Box::new(move |s, _| {
                        if let Some(op_i) = s {
                            let mut st = COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS;
                            if unsafe { op_i.State(&mut st) }.is_ok()
                                && st != COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS
                            {
                                let (mut r, mut t) = (0i64, 0i64);
                                let _ = unsafe { op_i.BytesReceived(&mut r) };
                                let _ = unsafe { op_i.TotalBytesToReceive(&mut t) };
                                let final_sz = t.max(r).max(
                                    std::fs::metadata(&i_rp_s).map(|m| m.len() as i64).unwrap_or(0),
                                );
                                let st_name = if st == COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED {
                                    "completed"
                                } else {
                                    "cancelled"
                                };
                                let _ = i_app_s.emit_to(&i_ch_s, "kuro-incognito-download-update", serde_json::json!({
                                    "id": incog_id, "url": "", "filename": i_fn_s, "save_path": i_rp_s,
                                    "received_bytes": final_sz, "total_bytes": final_sz,
                                    "state": st_name, "vt_status": "clean", "vt_malicious": 0,
                                    "vt_summary": "Инкогнито (без записи в историю)", "speed_bps": 0, "eta_secs": 0
                                }));
                            }
                        }
                        Ok(())
                    }));
                    let _ = unsafe { op.add_StateChanged(&sh, &mut st_tok) };
                    let mut cur_st = COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS;
                    if unsafe { op.State(&mut cur_st) }.is_ok()
                        && cur_st == COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED
                    {
                        let final_sz = tot.max(
                            std::fs::metadata(&result_path).map(|m| m.len() as i64).unwrap_or(0),
                        );
                        emit_incog(&dl_app, &dl_chrome, "completed", final_sz, final_sz);
                    }
                    return Ok(());
                }

                let mut total_bytes = 0i64;
                let _ = unsafe { op.TotalBytesToReceive(&mut total_bytes) };

                let dl_id = match dl_app.state::<AppState>().db.lock() {
                    Ok(conn) => match storage::insert_download(
                        &conn,
                        &dl_url,
                        &filename,
                        &result_path,
                        total_bytes.max(0),
                    ) {
                        Ok(item) => item.id,
                        Err(_) => return Ok(()),
                    },
                    Err(_) => return Ok(()),
                };

                let tab_favicon = dl_app
                    .state::<AppState>()
                    .tabs
                    .lock()
                    .ok()
                    .and_then(|mgr| {
                        mgr.windows
                            .get(&dl_win)
                            .and_then(|ws| ws.tabs.get(&tab_id).map(|t| t.favicon.clone()))
                    })
                    .unwrap_or_default();

                // Detect blank transient download tab (e.g. target="_blank" redirect -> attachment)
                let current_src = sender
                    .and_then(|wv_s| {
                        let mut p = PWSTR::null();
                        unsafe { wv_s.Source(&mut p) }
                            .ok()
                            .map(|_| webview2_com::take_pwstr(p))
                    })
                    .unwrap_or_default();
                let is_transient_blank = current_src.is_empty() || current_src == "about:blank";

                let lower_name = filename.to_lowercase();
                let use_direct_rust_stream = dl_url.starts_with("http")
                    && (lower_name.ends_with(".msi")
                        || lower_name.ends_with(".exe")
                        || lower_name.ends_with(".msix")
                        || lower_name.ends_with(".bat")
                        || lower_name.ends_with(".cmd")
                        || lower_name.ends_with(".ps1")
                        || lower_name.ends_with(".scr"));

                downloads::clear_user_cancelled(dl_id);
                if use_direct_rust_stream {
                    // Bypass WebView2's hidden SmartScreen "Keep dangerous file" stall at 100% on .msi/.exe
                    let _ = unsafe { args.SetCancel(true) };
                } else {
                    downloads::register_active_download(dl_id, op.clone());
                }
                downloads::start_download_metrics(dl_id, now_millis());
                downloads::emit_download_update(&dl_app, dl_id);

                // Trigger smooth in-page flying app icon from the clicked Download button!
                if let Some(tab_wv) = dl_app.get_webview(&dl_tab_label) {
                    let fav_json =
                        serde_json::to_string(&tab_favicon).unwrap_or_else(|_| "\"\"".into());
                    let name_json =
                        serde_json::to_string(&filename).unwrap_or_else(|_| "\"\"".into());
                    let fly_js = format!(
                        "if (window.__kuroFlyDownloadIcon) window.__kuroFlyDownloadIcon({}, {});",
                        fav_json, name_json
                    );
                    let _ = tab_wv.eval(&fly_js);
                }

                // Notify top bar to animate catch ripple on the Downloads button
                let _ = dl_app.emit_to(
                    &dl_chrome,
                    "kuro-download-started",
                    DownloadStartedPayload {
                        id: dl_id,
                        filename: filename.clone(),
                        favicon: tab_favicon,
                        tab_id,
                    },
                );

                // Open the compact Chrome-style floating downloads rectangle on the UI main thread!
                {
                    let pop_app = dl_app.clone();
                    let pop_win = dl_win.clone();
                    tauri::async_runtime::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(380)).await;
                        let is_fs = pop_app
                            .state::<AppState>()
                            .tabs
                            .lock()
                            .ok()
                            .and_then(|m| m.windows.get(&pop_win).map(|w| w.overlay.video_fullscreen))
                            .unwrap_or(false);
                        if !is_fs {
                            let app_ui = pop_app.clone();
                            let win_ui = pop_win.clone();
                            let _ = pop_app.run_on_main_thread(move || {
                                let _ = downloads::show_downloads_popup(&app_ui, &win_ui, false);
                            });
                        }
                    });
                }

                if is_transient_blank {
                    let _ = dl_app.emit_to(
                        &dl_chrome,
                        "kuro-close-transient-tab",
                        CloseTransientTabPayload { tab_id },
                    );
                }

                if use_direct_rust_stream {
                    downloads::spawn_reqwest_fallback_download(
                        dl_app.clone(),
                        dl_id,
                        dl_url,
                        filename,
                        result_path,
                    );
                    return Ok(());
                }

                {
                    let prog_app = dl_app.clone();
                    let last_ms = Arc::new(AtomicU64::new(0));
                    let mut b_token = 0i64;
                    let b_handler = BytesReceivedChangedEventHandler::create(Box::new(
                        move |sender, _| {
                            let Some(op_inner) = sender else {
                                return Ok(());
                            };
                            let now = now_millis();
                            let prev = last_ms.load(Ordering::Relaxed);
                            if now.saturating_sub(prev) < 100 {
                                return Ok(());
                            }
                            last_ms.store(now, Ordering::Relaxed);

                            let mut recv = 0i64;
                            let mut tot = 0i64;
                            let _ = unsafe { op_inner.BytesReceived(&mut recv) };
                            let _ = unsafe { op_inner.TotalBytesToReceive(&mut tot) };
                            let recv_clamped = recv.max(0);
                            let tot_clamped = tot.max(0);
                            downloads::update_download_metrics(
                                dl_id,
                                recv_clamped,
                                tot_clamped,
                                now,
                            );
                            if let Ok(conn) = prog_app.state::<AppState>().db.lock() {
                                storage::update_download_progress(
                                    &conn,
                                    dl_id,
                                    recv_clamped,
                                    tot_clamped,
                                    "in_progress",
                                );
                            }
                            downloads::emit_download_update(&prog_app, dl_id);
                            Ok(())
                        },
                    ));
                    let _ = unsafe { op.add_BytesReceivedChanged(&b_handler, &mut b_token) };
                }

                {
                    let st_app = dl_app.clone();
                    let st_url = dl_url.clone();
                    let st_filename = filename.clone();
                    let st_path = result_path.clone();
                    let mut s_token = 0i64;
                    let s_handler =
                        StateChangedEventHandler::create(Box::new(move |sender, _| {
                            let Some(op_inner) = sender else {
                                return Ok(());
                            };
                            let mut st = COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS;
                            if unsafe { op_inner.State(&mut st) }.is_err() {
                                return Ok(());
                            }
                            let mut recv = 0i64;
                            let mut tot = 0i64;
                            let _ = unsafe { op_inner.BytesReceived(&mut recv) };
                            let _ = unsafe { op_inner.TotalBytesToReceive(&mut tot) };

                            if st == COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED {
                                downloads::unregister_active_download(dl_id);
                                downloads::clear_download_metrics(dl_id);
                                downloads::clear_user_cancelled(dl_id);
                                let final_size = if tot > 0 {
                                    tot
                                } else if recv > 0 {
                                    recv
                                } else {
                                    std::fs::metadata(&st_path)
                                        .map(|m| m.len() as i64)
                                        .unwrap_or(0)
                                };
                                if let Ok(conn) = st_app.state::<AppState>().db.lock() {
                                    storage::update_download_progress(
                                        &conn,
                                        dl_id,
                                        final_size,
                                        final_size,
                                        "completed",
                                    );
                                }
                                downloads::emit_download_update(&st_app, dl_id);
                                downloads::spawn_download_security_scan(
                                    st_app.clone(),
                                    dl_id,
                                    st_filename.clone(),
                                    st_path.clone(),
                                );
                            } else if st == COREWEBVIEW2_DOWNLOAD_STATE_INTERRUPTED {
                                downloads::unregister_active_download(dl_id);
                                // If the user did NOT click cancel (e.g. WebView2 SmartScreen / policy dropped .msi/.exe),
                                // seamlessly resume with Kuro's native reqwest streaming downloader for 1st-try reliability!
                                if !downloads::is_user_cancelled(dl_id)
                                    && st_url.starts_with("http")
                                {
                                    downloads::spawn_reqwest_fallback_download(
                                        st_app.clone(),
                                        dl_id,
                                        st_url.clone(),
                                        st_filename.clone(),
                                        st_path.clone(),
                                    );
                                } else {
                                    downloads::clear_download_metrics(dl_id);
                                    downloads::clear_user_cancelled(dl_id);
                                    if let Ok(conn) = st_app.state::<AppState>().db.lock() {
                                        storage::update_download_progress(
                                            &conn,
                                            dl_id,
                                            recv.max(0),
                                            tot.max(0),
                                            "cancelled",
                                        );
                                    }
                                    downloads::emit_download_update(&st_app, dl_id);
                                }
                            }
                            Ok(())
                        }));
                    let _ = unsafe { op.add_StateChanged(&s_handler, &mut s_token) };

                    // Catch fast/small/blob downloads that already completed BEFORE add_StateChanged attached!
                    let mut cur_st = COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS;
                    if unsafe { op.State(&mut cur_st) }.is_ok()
                        && cur_st == COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED
                    {
                        downloads::unregister_active_download(dl_id);
                        downloads::clear_download_metrics(dl_id);
                        downloads::clear_user_cancelled(dl_id);
                        let final_size = total_bytes
                            .max(
                                std::fs::metadata(&result_path)
                                    .map(|m| m.len() as i64)
                                    .unwrap_or(0),
                            );
                        if let Ok(conn) = dl_app.state::<AppState>().db.lock() {
                            storage::update_download_progress(
                                &conn,
                                dl_id,
                                final_size,
                                final_size,
                                "completed",
                            );
                        }
                        downloads::emit_download_update(&dl_app, dl_id);
                        downloads::spawn_download_security_scan(
                            dl_app.clone(),
                            dl_id,
                            filename.clone(),
                            result_path.clone(),
                        );
                    }
                }

                Ok(())
            }));
            let _ = unsafe { wv4.add_DownloadStarting(&handler, &mut token) };
        }

        // 6. Accelerator keys so browser shortcuts work while website WebView2 has focus
        {
            let key_app = app_for_hooks.clone();
            let key_win = window_label.clone();
            let key_chrome = chrome_label.clone();
            let key_tab_label = tab_label.clone();
            let mut token = 0i64;
            let handler = AcceleratorKeyPressedEventHandler::create(Box::new(move |_, args| {
                let Some(args) = args else {
                    return Ok(());
                };
                let mut kind = COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN;
                let mut vk = 0u32;
                if unsafe { args.KeyEventKind(&mut kind) }.is_err()
                    || unsafe { args.VirtualKey(&mut vk) }.is_err()
                {
                    return Ok(());
                }
                if kind != COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN
                    && kind != COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN
                {
                    return Ok(());
                }

                let ctrl = key_down(0x11);
                let shift = key_down(0x10);
                let alt = key_down(0x12);

                let mut focus_chrome = false;
                let action: Option<String> = if vk == 0x7B && !ctrl && !alt && !shift {
                    if let Some(target_wv) = key_app.get_webview(&key_tab_label) {
                        target_wv.open_devtools();
                    }
                    let _ = unsafe { args.SetHandled(true) };
                    return Ok(());
                } else if vk == 0x74 && !ctrl && !alt {
                    Some("reload".into())
                } else if vk == 0xA6 && !ctrl && !alt {
                    Some("back".into())
                } else if vk == 0xA7 && !ctrl && !alt {
                    Some("forward".into())
                } else if vk == 0xA8 && !ctrl && !alt {
                    Some("reload".into())
                } else if alt && !ctrl && vk == 0x25 {
                    Some("back".into())
                } else if alt && !ctrl && vk == 0x27 {
                    Some("forward".into())
                } else if vk == 0x1B && !ctrl && !alt && !shift {
                    let close_find = key_app
                        .state::<AppState>()
                        .tabs
                        .lock()
                        .ok()
                        .and_then(|mgr| {
                            mgr.windows
                                .get(&key_win)
                                .map(|ws| ws.overlay.find_open && !ws.overlay.video_fullscreen)
                        })
                        .unwrap_or(false);
                    if close_find {
                        Some("close-find".into())
                    } else {
                        None
                    }
                } else if ctrl && !alt {
                    match vk {
                        0x54 if shift => Some("reopen-tab".into()),
                        0x54 => Some("new-tab".into()),
                        0x57 => Some("close-tab".into()),
                        0x4C => {
                            focus_chrome = true;
                            Some("address".into())
                        }
                        0x46 => {
                            focus_chrome = true;
                            Some("find".into())
                        }
                        0x52 => Some("reload".into()),
                        0x09 if shift => Some("prev-tab".into()),
                        0x09 => Some("next-tab".into()),
                        0x43 if shift => Some("copy-url".into()),
                        0x4E if shift => Some("incognito".into()),
                        0x4E => Some("new-window".into()),
                        0x41 if shift => {
                            focus_chrome = true;
                            Some("ai".into())
                        }
                        0x4B if !shift => {
                            focus_chrome = true;
                            Some("command-palette".into())
                        }
                        0x50 if shift => {
                            focus_chrome = true;
                            Some("command-palette".into())
                        }
                        0x53 if shift => Some("screenshot".into()),
                        0x44 => Some("bookmark".into()),
                        0x4A => Some("downloads".into()),
                        0xBB | 0x6B => Some("zoom-in".into()),
                        0xBD | 0x6D => Some("zoom-out".into()),
                        0x30 | 0x60 => Some("zoom-reset".into()),
                        0x31..=0x39 if !shift => Some(format!("tab-{}", vk - 0x30)),
                        _ => None,
                    }
                } else {
                    None
                };

                if let Some(act) = action {
                    let _ = unsafe { args.SetHandled(true) };
                    if focus_chrome {
                        if let Some(c) = key_app.get_webview(&key_chrome) {
                            let _ = c.set_focus();
                        }
                    }
                    let _ =
                        key_app.emit_to(&key_chrome, "kuro-shortcut", ShortcutPayload { action: act });
                }

                Ok(())
            }));
            let _ = unsafe { controller.add_AcceleratorKeyPressed(&handler, &mut token) };
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_rect_respects_drawer_find_and_fullscreen() {
        let base = compute_content_rect(OverlayState::default(), 0.0, 1280.0, 800.0);
        assert_eq!(base, (0.0, 58.0, 1280.0, 742.0));

        let max_win = compute_content_rect(OverlayState::default(), 8.0, 1936.0, 1096.0);
        assert_eq!(max_win, (8.0, 66.0, 1920.0, 1022.0));

        let drawer = compute_content_rect(
            OverlayState {
                drawer_open: true,
                ..Default::default()
            },
            0.0,
            1280.0,
            800.0,
        );
        assert_eq!(drawer, (0.0, 58.0, 936.0, 742.0));

        let find_and_drawer = compute_content_rect(
            OverlayState {
                drawer_open: true,
                find_open: true,
                ..Default::default()
            },
            0.0,
            1280.0,
            800.0,
        );
        assert_eq!(find_and_drawer, (0.0, 106.0, 936.0, 694.0));

        let fs = compute_content_rect(
            OverlayState {
                drawer_open: true,
                find_open: true,
                video_fullscreen: true,
                ..Default::default()
            },
            8.0,
            1920.0,
            1080.0,
        );
        assert_eq!(fs, (0.0, 0.0, 1920.0, 1080.0));
    }

    #[test]
    fn url_normalization_and_window_labels() {
        assert_eq!(normalize_url(""), "kuro://newtab");
        assert_eq!(normalize_url("github.com"), "https://github.com");
        assert_eq!(
            normalize_url("rust tauri"),
            "https://www.google.com/search?q=rust+tauri"
        );
        assert_eq!(tab_webview_label("main", 3), "tab-3");
        assert_eq!(tab_webview_label("incognito-1", 3), "incognito-1-tab-3");
        assert_eq!(tab_webview_label("window-1", 2), "window-1-tab-2");
        assert_eq!(chrome_webview_label("main"), "chrome");
        assert_eq!(chrome_webview_label("incognito-2"), "chrome-incognito-2");
        assert_eq!(chrome_webview_label("window-1"), "chrome-window-1");

        let mut mgr = TabManager::new();
        let ws = mgr.get_or_init_window("window-1");
        assert!(!ws.is_incognito);
        assert_eq!(ws.chrome_label, "chrome-window-1");
        let inc = mgr.get_or_init_window("incognito-1");
        assert!(inc.is_incognito);
        assert!(KURO_WEBVIEW2_ARGS.contains("--renderer-process-limit=2"));
        assert!(KURO_WEBVIEW2_ARGS.contains("--max-old-space-size=192"));
        assert!(KURO_WEBVIEW2_ARGS.contains("--use-angle=d3d11"));
        assert!(KURO_WEBVIEW2_ARGS.contains("--force-gpu-mem-available-mb=64"));
        assert!(is_likely_download_url(
            &Url::parse("https://nodejs.org/dist/v26.15.1/node-v26.15.1-x64.msi").unwrap()
        ));
        // about:blank & blob:http(s) must never become Google searches and must keep opener-linked popups
        assert_eq!(normalize_url("about:blank"), "about:blank");
        assert_eq!(normalize_url("ABOUT:BLANK#player"), "about:blank#player");
        assert_eq!(
            normalize_url("blob:https://video.example.com/abc-123"),
            "blob:https://video.example.com/abc-123"
        );
        assert!(is_blank_or_blob_popup_url(&Url::parse("about:blank").unwrap()));
        assert!(is_blank_or_blob_popup_url(&Url::parse("about:blank#video").unwrap()));
        assert!(is_blank_or_blob_popup_url(
            &Url::parse("blob:https://player.example.com/550e8400").unwrap()
        ));
        assert!(!is_blank_or_blob_popup_url(&Url::parse("https://example.com").unwrap()));
        assert!(!is_blank_or_blob_popup_url(&Url::parse("blob:file:///C:/x").unwrap()));

        // Ephemeral disposable incognito directory creates isolated kuro-incog-* temp path
        let d = make_ephemeral_incognito_dir("incognito-test");
        assert!(d.exists());
        assert!(d
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("kuro-incog-")));
        let _ = std::fs::remove_dir_all(&d);
        assert!(is_likely_download_url(
            &Url::parse("https://github.com/org/repo/releases/download/v1.0/app.exe").unwrap()
        ));
        assert!(!is_likely_download_url(
            &Url::parse("https://nodejs.org/uk/download").unwrap()
        ));
    }

    #[test]
    fn collects_live_win32_memory_stats_for_current_process() {
        let stats = collect_live_memory_stats(3, 5);
        assert_eq!(stats.active_tabs, 3);
        assert_eq!(stats.sleeping_tabs, 5);
        assert!(stats.process_count >= 1);
        #[cfg(windows)]
        {
            assert!(stats.host_mb > 0.0);
            assert!(stats.total_private_mb >= stats.host_mb);
            assert!(stats.commit_mb >= stats.host_mb);
        }
    }

    #[test]
    fn screenshot_naming_and_collision_avoidance() {
        let stem = format_screenshot_stem(2026, 12, 29, 9, 5, 7);
        assert_eq!(stem, "kuro-20261229-090507");

        let tmp = std::env::temp_dir().join(format!("kuro-shot-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let p1 = resolve_screenshot_save_path_in(&[tmp.clone()], &stem).unwrap();
        assert_eq!(p1.file_name().unwrap().to_str().unwrap(), "kuro-20261229-090507.png");
        std::fs::write(&p1, b"png").unwrap();

        let p2 = resolve_screenshot_save_path_in(&[tmp.clone()], &stem).unwrap();
        assert_eq!(p2.file_name().unwrap().to_str().unwrap(), "kuro-20261229-090507-2.png");
        let _ = std::fs::remove_dir_all(&tmp);

        assert!(theme_inject::READER_MODE_TOGGLE_SCRIPT.contains("kuro-reader-overlay"));
        assert!(theme_inject::READER_MODE_TOGGLE_SCRIPT.contains("Режим чтения"));
        assert!(!theme_inject::READER_MODE_TOGGLE_SCRIPT.contains("innerHTML"));
    }

    #[test]
    fn mouse_side_buttons_decode_back_and_forward_cleanly() {
        // Raw input triggers strictly on UP flags (0x0080 / 0x0200); DOWN flags return None
        assert_eq!(decode_raw_mouse_side_action(0x0080), Some("back"));
        assert_eq!(decode_raw_mouse_side_action(0x0200), Some("forward"));
        assert_eq!(decode_raw_mouse_side_action(0x0040), None);
        assert_eq!(decode_raw_mouse_side_action(0x0100), None);
        assert_eq!(decode_raw_mouse_side_action(0x0001), None);
        assert_eq!(decode_raw_mouse_side_action(0x0000), None);
        // Combined flags with other mouse buttons still decode UP cleanly
        assert_eq!(decode_raw_mouse_side_action(0x0080 | 0x0002), Some("back"));
        assert_eq!(decode_raw_mouse_side_action(0x0200 | 0x0001), Some("forward"));

        // WM_APPCOMMAND decodes across standard & mouse/key device bits (including FAPPCOMMAND_MOUSE 0x8000)
        assert_eq!(decode_appcommand_nav_action((1isize) << 16), Some("back"));
        assert_eq!(decode_appcommand_nav_action((2isize) << 16), Some("forward"));
        assert_eq!(decode_appcommand_nav_action((3isize) << 16), Some("reload"));
        assert_eq!(
            decode_appcommand_nav_action(((0x8000u32 | 1u32) as i32 as isize) << 16),
            Some("back")
        );
        assert_eq!(
            decode_appcommand_nav_action(((0x8000u32 | 2u32) as i32 as isize) << 16),
            Some("forward")
        );
        assert_eq!(decode_appcommand_nav_action((9isize) << 16), None);
        assert_eq!(decode_appcommand_nav_action(0), None);

        // WM_XBUTTONUP / WM_XBUTTONDOWN high-word decoding (preserving low-word modifier flags)
        assert_eq!(decode_xbutton_nav_action(1usize << 16), Some("back"));
        assert_eq!(decode_xbutton_nav_action((1usize << 16) | 0x0008), Some("back"));
        assert_eq!(decode_xbutton_nav_action(2usize << 16), Some("forward"));
        assert_eq!(decode_xbutton_nav_action((2usize << 16) | 0x0004), Some("forward"));
        assert_eq!(decode_xbutton_nav_action(3usize << 16), None);
        assert_eq!(decode_xbutton_nav_action(0), None);

        // MouseNavDedup: hold >= 500ms + release emits exactly once across WM_INPUT + WM_XBUTTONUP + WM_APPCOMMAND
        let mut dedup = MouseNavDedup::default();
        assert_eq!(dedup.on_raw_input(0x0040, true, 1000), None); // DOWN ignored
        assert_eq!(dedup.on_raw_input(0x0080, true, 1500), Some("back")); // UP emits once
        assert_eq!(dedup.on_xbutton_up(1usize << 16, 1502), None); // deduplicated
        assert_eq!(dedup.on_appcommand(((0x8000u32 | 1u32) as i32 as isize) << 16, 1504), None);

        // Rapid Back -> Forward (different actions) is NOT swallowed
        assert_eq!(dedup.on_raw_input(0x0200, true, 1550), Some("forward"));
        // Duplicate Forward within 160ms IS swallowed
        assert_eq!(dedup.on_xbutton_up(2usize << 16, 1600), None);
        // After 160ms cooldown, next click emits cleanly
        assert_eq!(dedup.on_raw_input(0x0080, true, 1700), Some("back"));
        // Out-of-window raw UP never emits
        assert_eq!(dedup.on_raw_input(0x0080, false, 2000), None);

        assert!(CHILD_MOUSE_NAV_GUARD_SCRIPT.contains("e.button === 3 || e.button === 4"));
        assert!(PIP_TOGGLE_SCRIPT.contains("requestPictureInPicture"));
        assert!(PIP_TOGGLE_SCRIPT.contains("exitPictureInPicture"));
        assert!(PIP_TOGGLE_SCRIPT.contains("disablePictureInPicture"));
        assert!(PIP_TOGGLE_SCRIPT.contains("shadowRoot"));
        assert!(PIP_TOGGLE_SCRIPT.contains("'no-video'"));
        assert!(PIP_TOGGLE_SCRIPT.contains("'entered'"));
        assert!(PIP_TOGGLE_SCRIPT.contains("'exited'"));

        #[cfg(all(windows, target_pointer_width = "64"))]
        {
            assert_eq!(std::mem::size_of::<RawInputDevice>(), 16);
            assert_eq!(std::mem::size_of::<RawInputHeader>(), 24);
            assert_eq!(std::mem::size_of::<RawMouse>(), 24);
            assert_eq!(std::mem::size_of::<RawInputMouse>(), 48);
        }
    }

    #[test]
    fn kuro_webview2_args_preserve_ram_budget_and_single_env_invariants() {
        for flag in [
            "--use-angle=d3d11",
            "--force-gpu-mem-available-mb=64",
            "--gpu-program-cache-size-kb=4096",
            "--disable-gpu-shader-disk-cache",
            "--num-raster-threads=1",
            "--renderer-process-limit=2",
            "--max-old-space-size=192",
            "--optimize-for-size",
            "--disk-cache-size=26214400",
            "--media-cache-size=12582912",
            "SkiaGraphite",
            "BackForwardCache",
            "Prerender2",
            "--disable-background-networking",
        ] {
            assert!(
                KURO_WEBVIEW2_ARGS.contains(flag),
                "KURO_WEBVIEW2_ARGS missing required RAM/perf flag: {}",
                flag
            );
        }

        // Verify every WebviewBuilder / WebviewWindowBuilder across src-tauri/src passes KURO_WEBVIEW2_ARGS
        // and disables Tauri's drag-drop blocker (so HTML5 file drop + SetAllowExternalDrop(true) stay intact).
        let sources = [
            ("lib.rs", include_str!("lib.rs")),
            ("tabs.rs", include_str!("tabs.rs")),
            ("downloads.rs", include_str!("downloads.rs")),
        ];
        let mut checked_builders = 0usize;
        for (name, src) in sources {
            let mut cursor = 0usize;
            while cursor < src.len() {
                let idx_wv = src[cursor..].find("WebviewBuilder::new(");
                let idx_win = src[cursor..].find("WebviewWindowBuilder::new(");
                let offset = match (idx_wv, idx_win) {
                    (Some(a), Some(b)) => a.min(b),
                    (Some(a), None) => a,
                    (None, Some(b)) => b,
                    (None, None) => break,
                };
                let start = cursor + offset;
                // Skip string literals inside test code itself
                if src[..start].ends_with('"') {
                    cursor = start + 1;
                    continue;
                }
                let end = (start + 900).min(src.len());
                let slice = &src[start..end];
                assert!(
                    slice.contains("additional_browser_args(") && slice.contains("KURO_WEBVIEW2_ARGS"),
                    "WebView builder in {} near byte {} missing KURO_WEBVIEW2_ARGS!",
                    name,
                    start
                );
                assert!(
                    slice.contains(".disable_drag_drop_handler()"),
                    "WebView builder in {} near byte {} missing .disable_drag_drop_handler()!",
                    name,
                    start
                );
                checked_builders += 1;
                cursor = start + 24;
            }
        }
        assert!(
            checked_builders >= 7,
            "Expected to verify all >=7 WebView builders across lib.rs/tabs.rs/downloads.rs, checked {}",
            checked_builders
        );
    }
}
