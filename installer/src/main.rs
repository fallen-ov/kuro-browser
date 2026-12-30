#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, Manager, RunEvent, WebviewWindow};

const PAYLOAD_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/kuro.exe.gz"));
const PAYLOAD_META_JSON: &str = include_str!(concat!(env!("OUT_DIR"), "/payload-meta.json"));
fn payload_is_placeholder() -> bool {
    option_env!("KURO_PAYLOAD_PLACEHOLDER") == Some("1")
}
const ICON_ICO: &[u8] = include_bytes!("../icons/icon.ico");

const EXTRA_REQUIRED_SPACE_BYTES: u64 = 50 * 1024 * 1024;
const STREAM_CHUNK_SIZE: usize = 128 * 1024;
const KURO_EXE_NAME: &str = "Kuro.exe";
const KURO_ICO_NAME: &str = "kuro.ico";
const KURO_UNINSTALL_EXE_NAME: &str = "Kuro-Uninstall.exe";
const KURO_LNK_NAME: &str = "Kuro.lnk";
const KURO_APP_ID: &str = "ov.fallen.kuro";

static OPERATION_ACTIVE: AtomicBool = AtomicBool::new(false);
static PENDING_SELF_DELETE: OnceLock<Mutex<Option<(PathBuf, PathBuf)>>> = OnceLock::new();

struct BusyGuard;

impl BusyGuard {
    fn acquire() -> Result<Self, String> {
        if OPERATION_ACTIVE
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Ok(Self)
        } else {
            Err("Установка или удаление уже выполняется.".to_string())
        }
    }
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        OPERATION_ACTIVE.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PayloadMeta {
    version: String,
    uncompressed_size: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct InstallerInfo {
    version: String,
    mode: String,
    default_install_dir: String,
    existing_install_dir: Option<String>,
    is_update: bool,
    payload_size_bytes: u64,
    payload_sha256: String,
    webview2_version: Option<String>,
    free_space_bytes: u64,
    is_kuro_running: bool,
    has_taskbar_pin: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PathCheckResult {
    valid: bool,
    normalized_path: String,
    free_space_bytes: u64,
    is_update: bool,
    error: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstallOptions {
    install_dir: String,
    #[serde(default = "default_true")]
    create_desktop_shortcut: bool,
    #[serde(default = "default_true")]
    create_start_menu_shortcut: bool,
    #[serde(default)]
    enable_autostart: bool,
    #[serde(default = "default_true")]
    update_taskbar_pin: bool,
    #[serde(default = "default_true")]
    register_windows_apps: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct InstallResult {
    install_dir: String,
    exe_path: String,
    version: String,
    is_update: bool,
    shortcuts_created: Vec<String>,
    sha256_verified: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UninstallOptions {
    install_dir: String,
    #[serde(default = "default_true")]
    keep_user_data: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UninstallResult {
    removed_dir: String,
    kept_user_data: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct InstallProgress {
    step: u32,
    total_steps: u32,
    stage: String,
    percent: u32,
    bytes_written: u64,
    total_bytes: u64,
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UninstallRegistryValues {
    display_name: String,
    display_version: String,
    publisher: String,
    display_icon: String,
    install_location: String,
    uninstall_string: String,
    quiet_uninstall_string: String,
    install_date: String,
    estimated_size_kb: u32,
    no_modify: u32,
    no_repair: u32,
}

fn payload_meta() -> PayloadMeta {
    serde_json::from_str(PAYLOAD_META_JSON).unwrap_or_else(|_| PayloadMeta {
        version: env!("CARGO_PKG_VERSION").to_string(),
        uncompressed_size: 0,
        sha256: String::new(),
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn parse_cli_mode<I, S>(args: I) -> &'static str
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args.into_iter().skip(1) {
        let lower = arg.as_ref().trim().to_ascii_lowercase();
        if lower == "--uninstall" || lower == "/uninstall" || lower == "-uninstall" {
            return "uninstall";
        }
    }
    "install"
}

fn default_install_dir() -> String {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let trimmed = local_app_data.trim().trim_end_matches(['\\', '/']);
        if !trimmed.is_empty() {
            return format!("{}\\Programs\\Kuro", trimmed);
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim().trim_end_matches(['\\', '/']);
        if !trimmed.is_empty() {
            return format!("{}\\AppData\\Local\\Programs\\Kuro", trimmed);
        }
    }
    r"C:\Users\Public\Kuro".to_string()
}

fn taskbar_pin_path() -> Option<PathBuf> {
    let appdata = std::env::var("APPDATA").ok()?;
    let trimmed = appdata.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(trimmed)
            .join("Microsoft")
            .join("Internet Explorer")
            .join("Quick Launch")
            .join("User Pinned")
            .join("TaskBar")
            .join(KURO_LNK_NAME),
    )
}

fn is_reserved_dos_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    matches!(
        stem.to_ascii_uppercase().as_str(),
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

fn validate_path_syntax(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Укажите папку для установки.".to_string());
    }
    if trimmed.len() > 220 {
        return Err("Путь установки слишком длинный (максимум 220 символов).".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c == '\0') {
        return Err("Путь содержит недопустимые управляющие символы.".to_string());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("Сетевые UNC-пути не поддерживаются. Выберите локальный диск.".to_string());
    }

    let replaced = trimmed.replace('/', "\\");
    let mut normalized = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for ch in replaced.chars() {
        if ch == '\\' {
            if !prev_slash {
                normalized.push('\\');
            }
            prev_slash = true;
        } else {
            normalized.push(ch);
            prev_slash = false;
        }
    }

    let bytes = normalized.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(
            "Укажите полный локальный путь, начинающийся с буквы диска (например, C:\\Users\\...)."
                .to_string(),
        );
    }

    let rest = &normalized[3..];
    if rest.contains(':') {
        return Err(
            "Путь содержит недопустимый символ «:» (альтернативные потоки NTFS запрещены)."
                .to_string(),
        );
    }

    let drive_letter = (bytes[0] as char).to_ascii_uppercase();
    let trimmed_rest = rest.trim_end_matches('\\');
    if trimmed_rest.is_empty() {
        return Err("Нельзя устанавливать в корень диска. Выберите отдельную папку.".to_string());
    }

    let mut clean_segments: Vec<&str> = Vec::new();
    for seg in trimmed_rest.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err("Путь не должен содержать относительные сегменты «.» или «..».".to_string());
        }
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err("Имя папки не может заканчиваться пробелом или точкой.".to_string());
        }
        if seg
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err("Путь содержит запрещённые символы (< > \" | ? *).".to_string());
        }
        if is_reserved_dos_name(seg) {
            return Err(format!("Имя «{}» зарезервировано системой Windows.", seg));
        }
        clean_segments.push(seg);
    }

    if clean_segments.is_empty() {
        return Err("Нельзя устанавливать в корень диска. Выберите отдельную папку.".to_string());
    }

    let first_lower = clean_segments[0].to_ascii_lowercase();
    if matches!(
        first_lower.as_str(),
        "windows" | "system volume information" | "$recycle.bin" | "recovery" | "boot" | "perflogs"
    ) {
        return Err("Нельзя устанавливать в системную папку Windows.".to_string());
    }
    if clean_segments.iter().any(|s| {
        let l = s.to_ascii_lowercase();
        l == "system32" || l == "syswow64" || l == "winsxs"
    }) {
        return Err("Нельзя устанавливать в системный каталог System32/SysWOW64.".to_string());
    }
    if clean_segments.len() == 1
        && matches!(
            first_lower.as_str(),
            "program files" | "program files (x86)" | "programdata" | "users"
        )
    {
        return Err(
            "Выберите подпапку для Kuro, а не общую корневую папку системы.".to_string(),
        );
    }

    let final_path = format!("{}:\\{}", drive_letter, clean_segments.join("\\"));

    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let sr = sys_root.trim().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();
        if !sr.is_empty() {
            let fp_low = final_path.to_ascii_lowercase();
            if fp_low == sr || fp_low.starts_with(&format!("{}\\", sr)) {
                return Err("Нельзя устанавливать в системную папку Windows.".to_string());
            }
        }
    }

    Ok(final_path)
}

fn validate_install_path(raw: &str, payload_size_bytes: u64) -> PathCheckResult {
    let normalized = match validate_path_syntax(raw) {
        Ok(p) => p,
        Err(err) => {
            return PathCheckResult {
                valid: false,
                normalized_path: raw.trim().to_string(),
                free_space_bytes: 0,
                is_update: false,
                error: Some(err),
            };
        }
    };

    let required_bytes = payload_size_bytes.saturating_add(EXTRA_REQUIRED_SPACE_BYTES);
    let free_space = match get_free_disk_space(&normalized) {
        Some(bytes) => bytes,
        None => {
            return PathCheckResult {
                valid: false,
                normalized_path: normalized,
                free_space_bytes: 0,
                is_update: false,
                error: Some("Указанный диск недоступен или не существует.".to_string()),
            };
        }
    };

    let is_update = Path::new(&normalized).join(KURO_EXE_NAME).is_file();

    if free_space < required_bytes {
        let need_mb = (required_bytes + 1_048_575) / 1_048_576;
        let avail_mb = free_space / 1_048_576;
        return PathCheckResult {
            valid: false,
            normalized_path: normalized,
            free_space_bytes: free_space,
            is_update,
            error: Some(format!(
                "Недостаточно свободного места на диске: требуется {} МБ, доступно {} МБ.",
                need_mb, avail_mb
            )),
        };
    }

    PathCheckResult {
        valid: true,
        normalized_path: normalized,
        free_space_bytes: free_space,
        is_update,
        error: None,
    }
}

fn validate_path_for_uninstall(raw: &str) -> Result<String, String> {
    validate_path_syntax(raw)
}

fn current_yyyymmdd() -> String {
    // Civil date from Unix epoch (Howard Hinnant algorithm) — zero extra crate deps.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{:04}{:02}{:02}", year, m, d)
}

fn build_uninstall_registry_values(
    install_dir: &str,
    version: &str,
    uncompressed_size_bytes: u64,
) -> UninstallRegistryValues {
    let clean_dir = install_dir.trim().trim_end_matches('\\');
    let exe_path = format!("{}\\{}", clean_dir, KURO_EXE_NAME);
    let uninstaller_path = format!("{}\\{}", clean_dir, KURO_UNINSTALL_EXE_NAME);
    let estimated_kb = ((uncompressed_size_bytes.saturating_add(1023)) / 1024)
        .min(u32::MAX as u64) as u32;

    UninstallRegistryValues {
        display_name: "Kuro Browser".to_string(),
        display_version: version.to_string(),
        publisher: "Kuro Browser".to_string(),
        display_icon: format!("{},0", exe_path),
        install_location: clean_dir.to_string(),
        uninstall_string: format!("\"{}\" --uninstall", uninstaller_path),
        quiet_uninstall_string: format!("\"{}\" --uninstall", uninstaller_path),
        install_date: current_yyyymmdd(),
        estimated_size_kb: estimated_kb,
        no_modify: 1,
        no_repair: 1,
    }
}

fn stream_extract_and_verify_gzip<F>(
    gz_bytes: &[u8],
    dest_path: &Path,
    expected_sha256: &str,
    expected_size: Option<u64>,
    mut on_chunk: F,
) -> Result<(u64, String), String>
where
    F: FnMut(u64),
{
    let file = File::create(dest_path)
        .map_err(|e| format!("Не удалось создать временный файл установки: {}", e))?;
    let mut writer = BufWriter::with_capacity(STREAM_CHUNK_SIZE, file);
    let mut decoder = GzDecoder::new(gz_bytes);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut total_written: u64 = 0;

    let write_res: Result<(), String> = (|| {
        loop {
            let n = decoder
                .read(&mut buf)
                .map_err(|e| format!("Ошибка распаковки архива Kuro: {}", e))?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            writer
                .write_all(chunk)
                .map_err(|e| format!("Ошибка записи на диск: {}", e))?;
            hasher.update(chunk);
            total_written = total_written.saturating_add(n as u64);
            on_chunk(total_written);
        }
        writer
            .flush()
            .map_err(|e| format!("Ошибка сброса буфера файла: {}", e))?;
        let inner = writer
            .into_inner()
            .map_err(|e| format!("Ошибка завершения записи файла: {}", e))?;
        let _ = inner.sync_all();
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(dest_path);
        return Err(err);
    }

    let actual_hash = hex_encode(hasher.finalize().as_slice());
    let expected_clean = expected_sha256.trim().to_ascii_lowercase();

    if expected_clean.len() != 64 || actual_hash != expected_clean {
        let _ = fs::remove_file(dest_path);
        return Err(
            "Ошибка проверки целостности: контрольная сумма SHA-256 не совпала. Установка прервана."
                .to_string(),
        );
    }

    if let Some(exp_size) = expected_size {
        if exp_size > 0 && total_written != exp_size {
            let _ = fs::remove_file(dest_path);
            return Err(format!(
                "Ошибка проверки целостности: размер файла ({} Б) не совпадает с ожидаемым ({} Б).",
                total_written, exp_size
            ));
        }
    }

    Ok((total_written, actual_hash))
}

fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

fn path_is_inside_dir(file: &Path, dir: &Path) -> bool {
    let f = file
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let d = dir
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    f.starts_with(&format!("{}\\", d))
}

fn emit_progress(
    app: &AppHandle,
    step: u32,
    stage: &str,
    percent: u32,
    bytes_written: u64,
    total_bytes: u64,
    message: &str,
) {
    let _ = app.emit(
        "install-progress",
        InstallProgress {
            step,
            total_steps: 5,
            stage: stage.to_string(),
            percent: percent.min(100),
            bytes_written,
            total_bytes,
            message: message.to_string(),
        },
    );
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;

    use windows::core::{w, Interface, BOOL, HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_CANCELLED, HWND, LPARAM, WAIT_OBJECT_0, WPARAM,
    };
    use windows::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile,
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE,
    };
    use windows::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Programs, FileOpenDialog, IFileOpenDialog, IShellItem,
        IShellLinkW, SHChangeNotify, SHCreateItemFromParsingName, SHGetKnownFolderPath,
        ShellExecuteW, ShellLink, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS, KF_FLAG_DEFAULT,
        SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SIGDN_FILESYSPATH,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, SW_SHOWNORMAL, WM_CLOSE,
    };
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    struct ComStaGuard {
        should_uninit: bool,
    }

    impl ComStaGuard {
        fn init() -> Result<Self, String> {
            let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            if hr.is_ok() {
                Ok(Self {
                    should_uninit: true,
                })
            } else {
                Err(format!("COM initialization failed: {:?}", hr))
            }
        }
    }

    impl Drop for ComStaGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                unsafe { CoUninitialize() };
            }
        }
    }

    pub fn configure_webview2(win: &WebviewWindow) {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2Controller2, ICoreWebView2_13, COREWEBVIEW2_COLOR,
            COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK,
        };

        let _ = win.with_webview(|platform_wv| {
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
                if let Ok(settings) = unsafe { core_wv.Settings() } {
                    let _ = unsafe { settings.SetIsStatusBarEnabled(false) };
                    let _ = unsafe { settings.SetIsZoomControlEnabled(false) };
                    #[cfg(not(debug_assertions))]
                    {
                        use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings3;
                        let _ = unsafe { settings.SetAreDefaultContextMenusEnabled(false) };
                        let _ = unsafe { settings.SetAreDevToolsEnabled(false) };
                        if let Ok(settings3) = settings.cast::<ICoreWebView2Settings3>() {
                            let _ = unsafe { settings3.SetAreBrowserAcceleratorKeysEnabled(false) };
                        }
                    }
                }
            }
        });
    }

    pub fn get_free_disk_space(path_str: &str) -> Option<u64> {
        let path = Path::new(path_str);
        let mut probe: Option<PathBuf> = None;

        let mut cur = path;
        loop {
            if cur.exists() {
                probe = Some(cur.to_path_buf());
                break;
            }
            match cur.parent() {
                Some(parent) => cur = parent,
                None => break,
            }
        }

        let query_dir = match probe {
            Some(p) => p,
            None => {
                // Fall back to drive root (e.g. "C:\") if intermediate dirs don't exist yet.
                let mut comps = path.components();
                match (comps.next(), comps.next()) {
                    (Some(Component::Prefix(pre)), Some(Component::RootDir)) => {
                        let mut root = PathBuf::from(pre.as_os_str());
                        root.push("\\");
                        root
                    }
                    _ => return None,
                }
            }
        };

        let wide = HSTRING::from(query_dir.as_os_str());
        let mut free_available: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(wide.as_ptr()),
                Some(&mut free_available),
                None,
                None,
            )
            .is_ok()
        };
        if ok {
            Some(free_available)
        } else {
            None
        }
    }

    pub fn detect_webview2_version() -> Option<String> {
        let subkeys = [
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
        ];
        for (hive, subkey) in subkeys {
            if let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ) {
                if let Ok(pv) = key.get_value::<String, _>("pv") {
                    let trimmed = pv.trim();
                    if !trimmed.is_empty() && trimmed != "0.0.0.0" {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
        None
    }

    pub fn read_existing_install_dir(default_dir: &str, uninstall_mode: bool) -> Option<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\KuroBrowser",
            KEY_READ,
        ) {
            if let Ok(loc) = key.get_value::<String, _>("InstallLocation") {
                let cleaned = loc.trim().trim_end_matches('\\').to_string();
                if !cleaned.is_empty() {
                    let p = Path::new(&cleaned);
                    if p.join(KURO_EXE_NAME).is_file() || (uninstall_mode && p.is_dir()) {
                        return Some(cleaned);
                    }
                }
            }
        }

        if uninstall_mode {
            if let Ok(curr) = std::env::current_exe() {
                if let Some(parent) = curr.parent() {
                    let is_uninstaller = curr
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|n| n.eq_ignore_ascii_case(KURO_UNINSTALL_EXE_NAME))
                        .unwrap_or(false);
                    if is_uninstaller || parent.join(KURO_EXE_NAME).is_file() {
                        return Some(parent.to_string_lossy().to_string());
                    }
                }
            }
        }

        if Path::new(default_dir).join(KURO_EXE_NAME).is_file() {
            return Some(default_dir.to_string());
        }
        None
    }

    fn find_running_kuro_pids() -> Vec<u32> {
        let self_pid = std::process::id();
        let mut pids = Vec::new();
        let snapshot = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
            Ok(h) => h,
            Err(_) => return pids,
        };

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0 && pid != self_pid {
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                    if exe_name.eq_ignore_ascii_case(KURO_EXE_NAME) {
                        // Double-check full image path when accessible so we never touch anything
                        // other than Kuro.exe.
                        let verified = unsafe {
                            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                        }
                        .map(|h| {
                            let mut buf = vec![0u16; 1024];
                            let mut len = buf.len() as u32;
                            let ok = unsafe {
                                QueryFullProcessImageNameW(
                                    h,
                                    PROCESS_NAME_WIN32,
                                    PWSTR(buf.as_mut_ptr()),
                                    &mut len,
                                )
                                .is_ok()
                            };
                            let _ = unsafe { CloseHandle(h) };
                            if ok {
                                let full = String::from_utf16_lossy(&buf[..len as usize]);
                                Path::new(&full)
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .map(|n| n.eq_ignore_ascii_case(KURO_EXE_NAME))
                                    .unwrap_or(false)
                            } else {
                                true
                            }
                        })
                        .unwrap_or(true);

                        if verified {
                            pids.push(pid);
                        }
                    }
                }
                if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        let _ = unsafe { CloseHandle(snapshot) };
        pids
    }

    pub fn is_kuro_process_running() -> bool {
        !find_running_kuro_pids().is_empty()
    }

    unsafe extern "system" fn enum_close_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let target_pids = &*(lparam.0 as *const Vec<u32>);
        let mut pid: u32 = 0;
        let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid != 0 && target_pids.contains(&pid) {
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        BOOL(1)
    }

    pub fn stop_running_kuro() {
        let pids = find_running_kuro_pids();
        if pids.is_empty() {
            return;
        }

        // 1. Ask every Kuro.exe window to close gracefully.
        let _ = unsafe {
            EnumWindows(
                Some(enum_close_proc),
                LPARAM(&pids as *const Vec<u32> as isize),
            )
        };

        // 2. Wait up to 2.5 seconds for graceful shutdown.
        let deadline = Instant::now() + Duration::from_millis(2500);
        while Instant::now() < deadline {
            if find_running_kuro_pids().is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        // 3. Force-close any remaining Kuro.exe instances (still excluding self PID).
        let remaining = find_running_kuro_pids();
        let self_pid = std::process::id();
        for pid in remaining {
            if pid == self_pid {
                continue;
            }
            if let Ok(handle) =
                unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid) }
            {
                let _ = unsafe { TerminateProcess(handle, 0) };
                let _ = unsafe { WaitForSingleObject(handle, 2000) == WAIT_OBJECT_0 };
                let _ = unsafe { CloseHandle(handle) };
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    pub fn open_folder_dialog_sta(parent_hwnd: isize, initial_path: &str) -> Option<String> {
        let _com = ComStaGuard::init().ok()?;
        let result = (|| -> Option<String> {
            let dialog: IFileOpenDialog =
                unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }.ok()?;

            let opts = unsafe { dialog.GetOptions() }.ok()?;
            unsafe { dialog.SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM) }.ok()?;
            let _ = unsafe {
                dialog.SetTitle(&HSTRING::from("Выберите папку установки Kuro Browser"))
            };

            let trimmed = initial_path.trim();
            if !trimmed.is_empty() {
                let mut cur = Path::new(trimmed);
                while !cur.exists() {
                    match cur.parent() {
                        Some(p) => cur = p,
                        None => break,
                    }
                }
                if cur.exists() {
                    let wide = HSTRING::from(cur.as_os_str());
                    if let Ok(item) =
                        unsafe { SHCreateItemFromParsingName::<_, _, IShellItem>(&wide, None) }
                    {
                        let _ = unsafe { dialog.SetFolder(&item) };
                    }
                }
            }

            let owner = if parent_hwnd != 0 {
                Some(HWND(parent_hwnd as *mut c_void))
            } else {
                None
            };

            match unsafe { dialog.Show(owner) } {
                Ok(()) => {}
                Err(e) if e.code() == windows::core::HRESULT::from_win32(ERROR_CANCELLED.0) => {
                    return None;
                }
                Err(_) => return None,
            }

            let item = unsafe { dialog.GetResult() }.ok()?;
            let pwstr = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }.ok()?;
            let selected = unsafe { pwstr.to_string() }.ok();
            unsafe { CoTaskMemFree(Some(pwstr.0 as *const c_void)) };
            selected
        })();
        result
    }

    pub fn atomic_replace_with_retries(tmp_path: &Path, target_path: &Path) -> Result<(), String> {
        let src_w = HSTRING::from(tmp_path.as_os_str());
        let dst_w = HSTRING::from(target_path.as_os_str());
        let mut last_err = String::new();

        for attempt in 0..10 {
            let res = unsafe {
                MoveFileExW(
                    PCWSTR(src_w.as_ptr()),
                    PCWSTR(dst_w.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            match res {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e.to_string();
                    if attempt < 9 {
                        std::thread::sleep(Duration::from_millis(220));
                    }
                }
            }
        }

        let _ = fs::remove_file(tmp_path);
        Err(format!(
            "Не удалось обновить файл «{}» (возможно, он занят другим процессом): {}",
            target_path.display(),
            last_err
        ))
    }

    fn known_folder_path(folder_id: &windows::core::GUID) -> Option<PathBuf> {
        let pwstr = unsafe { SHGetKnownFolderPath(folder_id, KF_FLAG_DEFAULT, None) }.ok()?;
        let s = unsafe { pwstr.to_string() }.ok();
        unsafe { CoTaskMemFree(Some(pwstr.0 as *const c_void)) };
        s.map(PathBuf::from)
    }

    pub fn desktop_shortcut_path() -> Option<PathBuf> {
        known_folder_path(&FOLDERID_Desktop)
            .or_else(|| {
                std::env::var("USERPROFILE")
                    .ok()
                    .map(|p| PathBuf::from(p).join("Desktop"))
            })
            .map(|d| d.join(KURO_LNK_NAME))
    }

    pub fn start_menu_shortcut_path() -> Option<PathBuf> {
        known_folder_path(&FOLDERID_Programs)
            .or_else(|| {
                std::env::var("APPDATA").ok().map(|p| {
                    PathBuf::from(p)
                        .join("Microsoft")
                        .join("Windows")
                        .join("Start Menu")
                        .join("Programs")
                })
            })
            .map(|d| d.join(KURO_LNK_NAME))
    }

    pub fn create_shortcuts_sta(
        lnk_paths: Vec<PathBuf>,
        target_exe: PathBuf,
        working_dir: PathBuf,
        icon_path: PathBuf,
    ) -> Result<(), String> {
        if lnk_paths.is_empty() {
            return Ok(());
        }
        std::thread::spawn(move || -> Result<(), String> {
            let _com = ComStaGuard::init()?;
            let target_w = HSTRING::from(target_exe.as_os_str());
            let work_w = HSTRING::from(working_dir.as_os_str());
            let icon_w = HSTRING::from(icon_path.as_os_str());
            let desc_w = HSTRING::from("Kuro Browser");

            for lnk_path in lnk_paths {
                if let Some(parent) = lnk_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let link: IShellLinkW =
                    unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }
                        .map_err(|e| format!("IShellLinkW error: {}", e))?;
                unsafe {
                    link.SetPath(&target_w)
                        .map_err(|e| format!("SetPath error: {}", e))?;
                    link.SetWorkingDirectory(&work_w)
                        .map_err(|e| format!("SetWorkingDirectory error: {}", e))?;
                    link.SetIconLocation(&icon_w, 0)
                        .map_err(|e| format!("SetIconLocation error: {}", e))?;
                    link.SetDescription(&desc_w)
                        .map_err(|e| format!("SetDescription error: {}", e))?;
                }
                let persist: IPersistFile = link
                    .cast()
                    .map_err(|e| format!("IPersistFile cast error: {}", e))?;
                let lnk_w = HSTRING::from(lnk_path.as_os_str());
                unsafe {
                    persist
                        .Save(&lnk_w, true)
                        .map_err(|e| format!("Не удалось сохранить ярлык {}: {}", lnk_path.display(), e))?;
                }
            }
            Ok(())
        })
        .join()
        .map_err(|_| "Внутренняя ошибка потока создания ярлыков.".to_string())?
    }

    pub fn set_autostart(exe_path: &Path, enabled: bool) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let run_path = r"Software\Microsoft\Windows\CurrentVersion\Run";
        if enabled {
            let (key, _) = hkcu
                .create_subkey(run_path)
                .map_err(|e| format!("Ошибка записи автозапуска в реестр: {}", e))?;
            let value = format!("\"{}\"", exe_path.display());
            key.set_value("KuroBrowser", &value)
                .map_err(|e| format!("Ошибка записи значения KuroBrowser: {}", e))?;
        } else if let Ok(key) = hkcu.open_subkey_with_flags(run_path, winreg::enums::KEY_SET_VALUE)
        {
            let _ = key.delete_value("KuroBrowser");
        }
        Ok(())
    }

    pub fn register_windows_apps(
        install_dir: &str,
        exe_path: &Path,
        version: &str,
        uncompressed_size: u64,
    ) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);

        // 1. Add/Remove Programs (Apps & Features) entry.
        let vals = build_uninstall_registry_values(install_dir, version, uncompressed_size);
        let (uninst_key, _) = hkcu
            .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\KuroBrowser")
            .map_err(|e| format!("Ошибка регистрации в списке программ Windows: {}", e))?;
        uninst_key
            .set_value("DisplayName", &vals.display_name)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("DisplayVersion", &vals.display_version)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("Publisher", &vals.publisher)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("DisplayIcon", &vals.display_icon)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("InstallLocation", &vals.install_location)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("UninstallString", &vals.uninstall_string)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("QuietUninstallString", &vals.quiet_uninstall_string)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("InstallDate", &vals.install_date)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("EstimatedSize", &vals.estimated_size_kb)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("NoModify", &vals.no_modify)
            .map_err(|e| e.to_string())?;
        uninst_key
            .set_value("NoRepair", &vals.no_repair)
            .map_err(|e| e.to_string())?;

        // 2. KuroHTML ProgID + StartMenuInternet\Kuro + RegisteredApplications (Default Apps).
        let exe_str = exe_path.to_string_lossy().to_string();
        let icon_val = format!("\"{}\",0", exe_str);
        let open_cmd = format!("\"{}\" \"%1\"", exe_str);
        let launch_cmd = format!("\"{}\"", exe_str);

        let set_sz = |subkey: &str, name: &str, val: &str| -> Result<(), String> {
            let (k, _) = hkcu
                .create_subkey(subkey)
                .map_err(|e| format!("Ошибка реестра ({}): {}", subkey, e))?;
            k.set_value(name, &val)
                .map_err(|e| format!("Ошибка записи реестра ({}): {}", subkey, e))
        };

        set_sz(r"Software\Classes\KuroHTML", "", "Kuro Browser Document")?;
        set_sz(r"Software\Classes\KuroHTML\DefaultIcon", "", &icon_val)?;
        set_sz(
            r"Software\Classes\KuroHTML\shell\open\command",
            "",
            &open_cmd,
        )?;

        set_sz(r"Software\Clients\StartMenuInternet\Kuro", "", "Kuro")?;
        set_sz(
            r"Software\Clients\StartMenuInternet\Kuro\DefaultIcon",
            "",
            &icon_val,
        )?;
        set_sz(
            r"Software\Clients\StartMenuInternet\Kuro\shell\open\command",
            "",
            &launch_cmd,
        )?;
        set_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities",
            "ApplicationName",
            "Kuro",
        )?;
        set_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities",
            "ApplicationDescription",
            "Kuro — монохромный браузер с AdBlock, AI и Kuro Guard",
        )?;
        set_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities",
            "ApplicationIcon",
            &icon_val,
        )?;
        set_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities\URLAssociations",
            "http",
            "KuroHTML",
        )?;
        set_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities\URLAssociations",
            "https",
            "KuroHTML",
        )?;
        set_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities\FileAssociations",
            ".htm",
            "KuroHTML",
        )?;
        set_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities\FileAssociations",
            ".html",
            "KuroHTML",
        )?;
        set_sz(
            r"Software\RegisteredApplications",
            "Kuro",
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities",
        )?;

        Ok(())
    }

    pub fn unregister_windows_apps() {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(run) = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            winreg::enums::KEY_SET_VALUE,
        ) {
            let _ = run.delete_value("KuroBrowser");
        }
        let _ = hkcu.delete_subkey_all(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\KuroBrowser",
        );
        let _ = hkcu.delete_subkey_all(r"Software\Clients\StartMenuInternet\Kuro");
        if let Ok(reg_apps) = hkcu.open_subkey_with_flags(
            r"Software\RegisteredApplications",
            winreg::enums::KEY_SET_VALUE,
        ) {
            let _ = reg_apps.delete_value("Kuro");
        }
        let _ = hkcu.delete_subkey_all(r"Software\Classes\KuroHTML");
    }

    pub fn notify_shell_assoc_changed() {
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
        }
    }

    pub fn shell_open_target(target: &str) -> Result<(), String> {
        let wide = HSTRING::from(target);
        let rc = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (rc.0 as usize) <= 32 {
            Err(format!("Windows не удалось открыть «{}».", target))
        } else {
            Ok(())
        }
    }

    pub fn spawn_self_delete(exe_path: &Path, dir_path: &Path) {
        // Delete only the uninstaller binary itself and remove the install folder ONLY if empty.
        let exe_s = exe_path.to_string_lossy().replace('"', "");
        let dir_s = dir_path.to_string_lossy().replace('"', "");
        let cmd_line = format!(
            "ping 127.0.0.1 -n 3 >NUL & del /F /Q \"{}\" >NUL 2>&1 & rmdir \"{}\" >NUL 2>&1",
            exe_s, dir_s
        );
        let _ = Command::new("cmd.exe")
            .args(["/C", &cmd_line])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;
    pub fn configure_webview2(_win: &WebviewWindow) {}
    pub fn get_free_disk_space(_path_str: &str) -> Option<u64> {
        Some(10 * 1024 * 1024 * 1024)
    }
    pub fn detect_webview2_version() -> Option<String> {
        None
    }
    pub fn read_existing_install_dir(_default_dir: &str, _uninstall_mode: bool) -> Option<String> {
        None
    }
    pub fn is_kuro_process_running() -> bool {
        false
    }
    pub fn stop_running_kuro() {}
    pub fn open_folder_dialog_sta(_parent_hwnd: isize, _initial_path: &str) -> Option<String> {
        None
    }
    pub fn atomic_replace_with_retries(tmp_path: &Path, target_path: &Path) -> Result<(), String> {
        fs::rename(tmp_path, target_path).map_err(|e| e.to_string())
    }
    pub fn desktop_shortcut_path() -> Option<PathBuf> {
        None
    }
    pub fn start_menu_shortcut_path() -> Option<PathBuf> {
        None
    }
    pub fn create_shortcuts_sta(
        _lnk_paths: Vec<PathBuf>,
        _target_exe: PathBuf,
        _working_dir: PathBuf,
        _icon_path: PathBuf,
    ) -> Result<(), String> {
        Ok(())
    }
    pub fn set_autostart(_exe_path: &Path, _enabled: bool) -> Result<(), String> {
        Ok(())
    }
    pub fn register_windows_apps(
        _install_dir: &str,
        _exe_path: &Path,
        _version: &str,
        _uncompressed_size: u64,
    ) -> Result<(), String> {
        Ok(())
    }
    pub fn unregister_windows_apps() {}
    pub fn notify_shell_assoc_changed() {}
    pub fn shell_open_target(_target: &str) -> Result<(), String> {
        Ok(())
    }
    pub fn spawn_self_delete(_exe_path: &Path, _dir_path: &Path) {}
}

fn get_free_disk_space(path_str: &str) -> Option<u64> {
    win::get_free_disk_space(path_str)
}

fn schedule_self_delete_on_exit(exe_path: PathBuf, dir_path: PathBuf) {
    let lock = PENDING_SELF_DELETE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((exe_path, dir_path));
    }
}

fn trigger_pending_self_delete() {
    if let Some(lock) = PENDING_SELF_DELETE.get() {
        if let Ok(mut guard) = lock.lock() {
            if let Some((exe, dir)) = guard.take() {
                win::spawn_self_delete(&exe, &dir);
            }
        }
    }
}

fn remove_kuro_user_data_dirs() {
    for env_key in ["APPDATA", "LOCALAPPDATA"] {
        if let Ok(base) = std::env::var(env_key) {
            let trimmed = base.trim();
            if trimmed.is_empty() {
                continue;
            }
            let target = PathBuf::from(trimmed).join(KURO_APP_ID);
            if target.is_dir()
                && target
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| n.eq_ignore_ascii_case(KURO_APP_ID))
                    .unwrap_or(false)
            {
                let _ = fs::remove_dir_all(&target);
            }
        }
    }
}

#[tauri::command]
fn get_installer_info() -> InstallerInfo {
    let meta = payload_meta();
    let mode = parse_cli_mode(std::env::args()).to_string();
    let default_dir = default_install_dir();
    let existing = win::read_existing_install_dir(&default_dir, mode == "uninstall");
    let probe_dir = existing.as_deref().unwrap_or(&default_dir);
    let free_space_bytes = get_free_disk_space(probe_dir).unwrap_or(0);
    let has_taskbar_pin = taskbar_pin_path().map(|p| p.is_file()).unwrap_or(false);

    InstallerInfo {
        version: meta.version,
        mode,
        default_install_dir: default_dir,
        is_update: existing.is_some(),
        existing_install_dir: existing,
        payload_size_bytes: meta.uncompressed_size,
        payload_sha256: meta.sha256,
        webview2_version: win::detect_webview2_version(),
        free_space_bytes,
        is_kuro_running: win::is_kuro_process_running(),
        has_taskbar_pin,
    }
}

#[tauri::command]
fn check_install_path(path: String) -> PathCheckResult {
    let meta = payload_meta();
    validate_install_path(&path, meta.uncompressed_size)
}

#[tauri::command]
async fn browse_install_dir(
    window: WebviewWindow,
    current_path: Option<String>,
) -> Option<String> {
    #[cfg(windows)]
    let parent_hwnd: isize = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);
    #[cfg(not(windows))]
    let parent_hwnd: isize = {
        let _ = &window;
        0
    };

    let initial = current_path.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        std::thread::spawn(move || win::open_folder_dialog_sta(parent_hwnd, &initial))
            .join()
            .ok()
            .flatten()
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
async fn start_install(app: AppHandle, options: InstallOptions) -> Result<InstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || run_install_blocking(&app, options))
        .await
        .map_err(|e| format!("Сбой фоновой задачи установки: {}", e))?
}

fn run_install_blocking(app: &AppHandle, options: InstallOptions) -> Result<InstallResult, String> {
    let _busy = BusyGuard::acquire()?;

    if payload_is_placeholder() {
        return Err(
            "В установщик не встроен релизный образ Kuro. Соберите пакет через scripts/build-installer.ps1."
                .to_string(),
        );
    }

    let meta = payload_meta();
    let total_bytes = meta.uncompressed_size;

    // Step 1: Validate path, disk space & close running Kuro.exe
    emit_progress(
        app,
        1,
        "check",
        2,
        0,
        total_bytes,
        "Проверка пути установки и свободного места…",
    );

    let check = validate_install_path(&options.install_dir, total_bytes);
    if !check.valid {
        return Err(check
            .error
            .unwrap_or_else(|| "Некорректный путь установки.".to_string()));
    }

    let install_dir_str = check.normalized_path;
    let install_dir = PathBuf::from(&install_dir_str);
    let is_update = check.is_update;

    emit_progress(
        app,
        1,
        "check",
        7,
        0,
        total_bytes,
        "Проверка запущенных экземпляров Kuro Browser…",
    );
    if win::is_kuro_process_running() {
        emit_progress(
            app,
            1,
            "check",
            9,
            0,
            total_bytes,
            "Закрытие запущенного Kuro Browser…",
        );
        win::stop_running_kuro();
    }
    emit_progress(
        app,
        1,
        "check",
        12,
        0,
        total_bytes,
        "Система готова к установке",
    );

    // Step 2: Create directory & stream GZIP decode + SHA-256 hash
    fs::create_dir_all(&install_dir).map_err(|e| {
        format!(
            "Не удалось создать папку «{}» (проверьте права доступа): {}",
            install_dir.display(),
            e
        )
    })?;

    let tmp_exe = install_dir.join("Kuro.exe.tmp");
    let final_exe = install_dir.join(KURO_EXE_NAME);
    let icon_path = install_dir.join(KURO_ICO_NAME);

    emit_progress(
        app,
        2,
        "extract",
        13,
        0,
        total_bytes,
        "Распаковка Kuro Browser…",
    );

    let mut last_emit = Instant::now();
    let mut last_pct: u32 = 13;
    let (bytes_written, _verified_hash) = stream_extract_and_verify_gzip(
        PAYLOAD_GZ,
        &tmp_exe,
        &meta.sha256,
        Some(total_bytes),
        |written| {
            let pct = if total_bytes > 0 {
                12 + (((written.min(total_bytes) * 58) / total_bytes) as u32)
            } else {
                40
            };
            if pct > last_pct && last_emit.elapsed() >= Duration::from_millis(35) {
                last_pct = pct;
                last_emit = Instant::now();
                emit_progress(
                    app,
                    2,
                    "extract",
                    pct,
                    written,
                    total_bytes,
                    "Распаковка файлов Kuro Browser…",
                );
            }
        },
    )?;

    fs::write(&icon_path, ICON_ICO)
        .map_err(|e| format!("Не удалось записать файл значка kuro.ico: {}", e))?;

    emit_progress(
        app,
        2,
        "extract",
        72,
        bytes_written,
        total_bytes,
        "Распаковка завершена",
    );

    // Step 3: SHA-256 already verified fail-closed above; atomically deploy Kuro.exe & uninstaller
    emit_progress(
        app,
        3,
        "verify",
        75,
        bytes_written,
        total_bytes,
        "Контрольная сумма SHA-256 подтверждена, установка Kuro.exe…",
    );

    win::atomic_replace_with_retries(&tmp_exe, &final_exe)?;

    emit_progress(
        app,
        3,
        "verify",
        80,
        bytes_written,
        total_bytes,
        "Сохранение модуля удаления…",
    );

    if let Ok(curr_exe) = std::env::current_exe() {
        let target_uninst = install_dir.join(KURO_UNINSTALL_EXE_NAME);
        if !paths_equal_ci(&curr_exe, &target_uninst) {
            let tmp_uninst = install_dir.join("Kuro-Uninstall.exe.tmp");
            if fs::copy(&curr_exe, &tmp_uninst).is_ok() {
                let _ = win::atomic_replace_with_retries(&tmp_uninst, &target_uninst);
            }
        }
    }

    emit_progress(
        app,
        3,
        "verify",
        82,
        bytes_written,
        total_bytes,
        "Целостность SHA-256 проверена",
    );

    // Step 4: Native Win32 COM shortcuts, autostart & Windows registration
    emit_progress(
        app,
        4,
        "shortcuts",
        84,
        bytes_written,
        total_bytes,
        "Создание ярлыков…",
    );

    let mut shortcut_targets: Vec<PathBuf> = Vec::new();
    let mut shortcuts_created: Vec<String> = Vec::new();

    if options.create_desktop_shortcut {
        if let Some(p) = win::desktop_shortcut_path() {
            shortcut_targets.push(p);
            shortcuts_created.push("Рабочий стол".to_string());
        }
    }
    if options.create_start_menu_shortcut {
        if let Some(p) = win::start_menu_shortcut_path() {
            shortcut_targets.push(p);
            shortcuts_created.push("Меню «Пуск»".to_string());
        }
    }
    if options.update_taskbar_pin {
        if let Some(p) = taskbar_pin_path() {
            if p.is_file() {
                shortcut_targets.push(p);
                shortcuts_created.push("Панель задач".to_string());
            }
        }
    }

    win::create_shortcuts_sta(
        shortcut_targets,
        final_exe.clone(),
        install_dir.clone(),
        icon_path,
    )?;

    emit_progress(
        app,
        4,
        "shortcuts",
        88,
        bytes_written,
        total_bytes,
        "Настройка автозапуска и параметров Windows…",
    );

    win::set_autostart(&final_exe, options.enable_autostart)?;

    if options.register_windows_apps {
        emit_progress(
            app,
            4,
            "shortcuts",
            91,
            bytes_written,
            total_bytes,
            "Регистрация Kuro Browser в системе Windows…",
        );
        win::register_windows_apps(&install_dir_str, &final_exe, &meta.version, total_bytes)?;
    }

    emit_progress(
        app,
        4,
        "shortcuts",
        94,
        bytes_written,
        total_bytes,
        "Ярлыки и регистрация завершены",
    );

    // Step 5: Refresh Windows shell icon cache & finalize
    emit_progress(
        app,
        5,
        "finalize",
        97,
        bytes_written,
        total_bytes,
        "Обновление значков оболочки Windows…",
    );
    win::notify_shell_assoc_changed();

    emit_progress(
        app,
        5,
        "done",
        100,
        bytes_written,
        total_bytes,
        "Установка Kuro Browser завершена!",
    );

    Ok(InstallResult {
        install_dir: install_dir_str,
        exe_path: final_exe.to_string_lossy().to_string(),
        version: meta.version,
        is_update,
        shortcuts_created,
        sha256_verified: true,
    })
}

#[tauri::command]
async fn start_uninstall(
    app: AppHandle,
    options: UninstallOptions,
) -> Result<UninstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || run_uninstall_blocking(&app, options))
        .await
        .map_err(|e| format!("Сбой фоновой задачи удаления: {}", e))?
}

fn run_uninstall_blocking(
    app: &AppHandle,
    options: UninstallOptions,
) -> Result<UninstallResult, String> {
    let _busy = BusyGuard::acquire()?;

    emit_progress(
        app,
        1,
        "check",
        8,
        0,
        0,
        "Проверка пути и закрытие Kuro Browser…",
    );

    let normalized = validate_path_for_uninstall(&options.install_dir)?;
    let install_dir = PathBuf::from(&normalized);

    if win::is_kuro_process_running() {
        win::stop_running_kuro();
    }

    emit_progress(app, 2, "remove", 32, 0, 0, "Удаление файлов программы…");

    for file_name in [KURO_EXE_NAME, "Kuro.exe.tmp", KURO_ICO_NAME] {
        let p = install_dir.join(file_name);
        if p.is_file() {
            let mut removed = false;
            for attempt in 0..8 {
                if fs::remove_file(&p).is_ok() {
                    removed = true;
                    break;
                }
                if attempt < 7 {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            if !removed && file_name == KURO_EXE_NAME {
                return Err(format!(
                    "Не удалось удалить «{}». Закройте Kuro Browser и повторите попытку.",
                    p.display()
                ));
            }
        }
    }

    emit_progress(
        app,
        3,
        "shortcuts",
        58,
        0,
        0,
        "Удаление ярлыков и записей реестра…",
    );

    if let Some(p) = win::desktop_shortcut_path() {
        let _ = fs::remove_file(p);
    }
    if let Some(p) = win::start_menu_shortcut_path() {
        let _ = fs::remove_file(p);
    }
    win::unregister_windows_apps();

    if !options.keep_user_data {
        emit_progress(
            app,
            4,
            "userdata",
            80,
            0,
            0,
            "Удаление профиля и данных пользователя…",
        );
        remove_kuro_user_data_dirs();
    } else {
        emit_progress(
            app,
            4,
            "userdata",
            80,
            0,
            0,
            "Сохранение профиля пользователя…",
        );
    }

    emit_progress(app, 5, "finalize", 93, 0, 0, "Завершение удаления…");

    let self_inside = std::env::current_exe()
        .ok()
        .filter(|exe| path_is_inside_dir(exe, &install_dir));

    if let Some(curr_exe) = self_inside {
        schedule_self_delete_on_exit(curr_exe, install_dir.clone());
    } else {
        let uninst = install_dir.join(KURO_UNINSTALL_EXE_NAME);
        if uninst.is_file() {
            let _ = fs::remove_file(&uninst);
        }
        // Only removes the directory if empty (never wipes unrelated user files).
        let _ = fs::remove_dir(&install_dir);
    }

    win::notify_shell_assoc_changed();

    emit_progress(
        app,
        5,
        "done",
        100,
        0,
        0,
        "Kuro Browser успешно удалён",
    );

    Ok(UninstallResult {
        removed_dir: normalized,
        kept_user_data: options.keep_user_data,
    })
}

#[tauri::command]
fn launch_kuro(exe_path: String) -> Result<(), String> {
    let trimmed = exe_path.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c == '\0')
        || trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
    {
        return Err("Некорректный путь к Kuro.exe.".to_string());
    }
    let path = PathBuf::from(trimmed);
    let is_kuro = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case(KURO_EXE_NAME))
        .unwrap_or(false);
    if !is_kuro || !path.is_file() {
        return Err("Исполняемый файл Kuro.exe не найден.".to_string());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "Не удалось определить рабочую папку Kuro.exe.".to_string())?;
    Command::new(&path)
        .current_dir(parent)
        .spawn()
        .map_err(|e| format!("Не удалось запустить Kuro Browser: {}", e))?;
    Ok(())
}

#[tauri::command]
fn open_install_folder(dir_path: String) -> Result<(), String> {
    let normalized = validate_path_syntax(&dir_path)?;
    let path = Path::new(&normalized);
    if !path.is_dir() {
        return Err("Папка установки не найдена.".to_string());
    }
    win::shell_open_target(&normalized)
}

#[tauri::command]
fn open_default_apps_settings() -> Result<(), String> {
    win::shell_open_target("ms-settings:defaultapps")
}

#[tauri::command]
fn window_minimize(window: WebviewWindow) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
fn window_close(window: WebviewWindow) -> Result<(), String> {
    window.close().map_err(|e| e.to_string())
}

#[tauri::command]
fn window_start_drag(window: WebviewWindow) -> Result<(), String> {
    window.start_dragging().map_err(|e| e.to_string())
}

#[tauri::command]
fn window_ready(window: WebviewWindow) -> Result<(), String> {
    window.show().map_err(|e| e.to_string())?;
    let _ = window.set_focus();
    Ok(())
}

fn main() {
    let app = tauri::Builder::default()
        .setup(|app| {
            if let Some(win) = app.get_webview_window("main") {
                win::configure_webview2(&win);

                // Failsafe watchdog so the installer window always becomes visible even if the
                // frontend stalls before calling `window_ready`.
                let win_watchdog = win.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(1200));
                    if !win_watchdog.is_visible().unwrap_or(true) {
                        let _ = win_watchdog.show();
                        let _ = win_watchdog.set_focus();
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_installer_info,
            check_install_path,
            browse_install_dir,
            start_install,
            start_uninstall,
            launch_kuro,
            open_install_folder,
            open_default_apps_settings,
            window_minimize,
            window_close,
            window_start_drag,
            window_ready,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Kuro Setup application");

    app.run(|_app_handle, event| {
        if let RunEvent::Exit = event {
            trigger_pending_self_delete();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    fn make_gzip(data: &[u8]) -> (Vec<u8>, String) {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).expect("gzip write");
        let gz = enc.finish().expect("gzip finish");
        let digest = hex_encode(Sha256::digest(data).as_slice());
        (gz, digest)
    }

    fn temp_test_file(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("kuro_setup_test_{}_{}", std::process::id(), name));
        p
    }

    #[test]
    fn validate_install_path_accepts_valid_local_paths() {
        let base = default_install_dir();
        let res = validate_install_path(&base, 1024);
        assert!(res.valid, "expected valid default path, got: {:?}", res);
        assert!(res.error.is_none());
        assert!(res.free_space_bytes > 0);

        let norm = validate_path_syntax("c:/Apps//Kuro/Browser/").expect("valid syntax");
        assert_eq!(norm, r"C:\Apps\Kuro\Browser");
    }

    #[test]
    fn validate_install_path_rejects_empty_unc_ads_control_and_system_dirs() {
        let bad_cases = [
            "",
            "   ",
            r"\\server\share\Kuro",
            "//server/share/Kuro",
            r"\\?\C:\Kuro",
            r"C:\Kuro:hidden",
            r"C:\Apps\Kuro:zone.identifier",
            "C:\\Apps\\Kuro\x07",
            "C:\\Apps\\Kuro\nTest",
            r"C:\",
            r"D:\",
            r"C:\Windows",
            r"C:\Windows\Kuro",
            r"C:\Windows\System32\Kuro",
            r"D:\Windows\SysWOW64\Kuro",
            r"C:\Program Files",
            r"C:\Apps\..\Windows\Kuro",
            r"C:\Apps\CON\Kuro",
            r"C:\Apps\Kuro|Bad",
            "relative\\Kuro",
        ];

        for case in bad_cases {
            let res = validate_install_path(case, 1024);
            assert!(
                !res.valid && res.error.is_some(),
                "expected rejection for {:?}, got {:?}",
                case,
                res
            );
        }
    }

    #[test]
    fn validate_install_path_enforces_free_space_threshold() {
        let base = default_install_dir();
        // Ask for impossibly large payload size to verify free-space rejection.
        let res = validate_install_path(&base, u64::MAX / 2);
        assert!(!res.valid);
        assert!(res.error.is_some());
    }

    #[test]
    fn parse_cli_mode_detects_uninstall_and_default_install() {
        assert_eq!(parse_cli_mode(["Kuro-Setup.exe"]), "install");
        assert_eq!(parse_cli_mode(["Kuro-Setup.exe", "--silent"]), "install");
        assert_eq!(
            parse_cli_mode(["Kuro-Uninstall.exe", "--uninstall"]),
            "uninstall"
        );
        assert_eq!(
            parse_cli_mode(["Kuro-Uninstall.exe", "/UNINSTALL"]),
            "uninstall"
        );
        assert_eq!(
            parse_cli_mode(["Kuro-Uninstall.exe", "-uninstall"]),
            "uninstall"
        );
    }

    #[test]
    fn gzip_stream_extract_verifies_valid_payload_and_fails_closed_on_tampered_hash() {
        let sample: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let (gz, expected_hash) = make_gzip(&sample);

        // 1. Valid extraction succeeds, emits monotonic chunk offsets, and matches exact bytes.
        let ok_path = temp_test_file("valid_extract.bin");
        let mut progress_calls = 0usize;
        let mut last_written = 0u64;
        let (written, hash) = stream_extract_and_verify_gzip(
            &gz,
            &ok_path,
            &expected_hash,
            Some(sample.len() as u64),
            |w| {
                assert!(w >= last_written);
                last_written = w;
                progress_calls += 1;
            },
        )
        .expect("valid gzip extraction should succeed");

        assert_eq!(written, sample.len() as u64);
        assert_eq!(hash, expected_hash);
        assert!(progress_calls >= 2);
        assert_eq!(fs::read(&ok_path).expect("read extracted"), sample);
        let _ = fs::remove_file(&ok_path);

        // 2. Tampered expected SHA-256 fails closed AND deletes the temporary file.
        let bad_path = temp_test_file("tampered_extract.bin");
        let wrong_hash = "0".repeat(64);
        let err = stream_extract_and_verify_gzip(
            &gz,
            &bad_path,
            &wrong_hash,
            Some(sample.len() as u64),
            |_| {},
        )
        .expect_err("tampered hash must fail closed");
        assert!(err.contains("SHA-256"));
        assert!(
            !bad_path.exists(),
            "failed extraction must delete temporary file"
        );
    }

    #[test]
    fn embedded_payload_matches_embedded_metadata() {
        let meta = payload_meta();
        assert_eq!(meta.sha256.len(), 64);
        let out_path = temp_test_file("embedded_verify.bin");
        let (written, hash) = stream_extract_and_verify_gzip(
            PAYLOAD_GZ,
            &out_path,
            &meta.sha256,
            Some(meta.uncompressed_size),
            |_| {},
        )
        .expect("embedded payload must decompress and match payload-meta.json");
        assert_eq!(written, meta.uncompressed_size);
        assert_eq!(hash, meta.sha256.to_ascii_lowercase());
        let _ = fs::remove_file(&out_path);
    }

    #[test]
    fn build_uninstall_registry_values_formats_fields_cleanly() {
        let v = build_uninstall_registry_values(r"C:\Users\Test\AppData\Local\Programs\Kuro\", "2.0.0", 23_653_376);
        assert_eq!(v.display_name, "Kuro Browser");
        assert_eq!(v.display_version, "2.0.0");
        assert_eq!(v.publisher, "Kuro Browser");
        assert_eq!(
            v.install_location,
            r"C:\Users\Test\AppData\Local\Programs\Kuro"
        );
        assert_eq!(
            v.display_icon,
            r"C:\Users\Test\AppData\Local\Programs\Kuro\Kuro.exe,0"
        );
        assert_eq!(
            v.uninstall_string,
            r#""C:\Users\Test\AppData\Local\Programs\Kuro\Kuro-Uninstall.exe" --uninstall"#
        );
        assert_eq!(v.quiet_uninstall_string, v.uninstall_string);
        assert_eq!(v.estimated_size_kb, 23_099);
        assert_eq!(v.no_modify, 1);
        assert_eq!(v.no_repair, 1);
        assert_eq!(v.install_date.len(), 8);
        assert!(v.install_date.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn registry_map_smoke_test_uses_btree_keys_deterministically() {
        let v = build_uninstall_registry_values(r"D:\Kuro", "2.0.0", 1024);
        let mut map = BTreeMap::new();
        map.insert("DisplayName", v.display_name.as_str());
        map.insert("DisplayVersion", v.display_version.as_str());
        map.insert("InstallLocation", v.install_location.as_str());
        assert_eq!(map.get("InstallLocation"), Some(&r"D:\Kuro"));
    }
}
