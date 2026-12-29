use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use tauri::http::{Request, Response, StatusCode};

const MAX_WALLPAPER_BYTES: u64 = 250 * 1024 * 1024; // 250 MB (supports high-bitrate 1080p/4K MP4/WebM & large GIFs)
const MAX_RANGE_CHUNK: usize = 4 * 1024 * 1024;     // 4 MB streaming chunks for HTML5 <video>

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CustomMediaItem {
    pub id: String,
    pub label: String,
    pub kind: String, // "video" | "gif" | "image"
    pub url: String,
    pub filename: String,
}

fn is_safe_media_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 140
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn classify_ext(ext: &str) -> Option<(&'static str, &'static str)> {
    match ext.to_lowercase().as_str() {
        "mp4" => Some(("video", "video/mp4")),
        "webm" => Some(("video", "video/webm")),
        "gif" => Some(("gif", "image/gif")),
        "png" => Some(("image", "image/png")),
        "jpg" | "jpeg" => Some(("image", "image/jpeg")),
        "webp" => Some(("image", "image/webp")),
        "bmp" => Some(("image", "image/bmp")),
        _ => None,
    }
}

pub fn wallpapers_dir(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("wallpapers")
}

/* ---------- Native Win32 Open-File Dialog (comdlg32.dll, zero extra crates) ---------- */

#[cfg(windows)]
fn open_native_media_dialog() -> Option<PathBuf> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: *mut core::ffi::c_void,
        h_instance: *mut core::ffi::c_void,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: *mut core::ffi::c_void,
        lp_template_name: *const u16,
        pv_reserved: *mut core::ffi::c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    const OFN_PATHMUSTEXIST: u32 = 0x00000800;
    const OFN_FILEMUSTEXIST: u32 = 0x00001000;
    const OFN_NOCHANGEDIR: u32 = 0x00000008;
    const OFN_EXPLORER: u32 = 0x00080000;

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
    }

    // Double-NUL terminated Win32 filter string
    let mut filter: Vec<u16> = Vec::new();
    for part in [
        "Фоны Kuro (Фото, GIF, Видео)",
        "*.mp4;*.webm;*.gif;*.png;*.jpg;*.jpeg;*.webp;*.bmp",
        "Видео (MP4, WebM)",
        "*.mp4;*.webm",
        "GIF-анимации (*.gif)",
        "*.gif",
        "Фото (PNG, JPG, WebP, BMP)",
        "*.png;*.jpg;*.jpeg;*.webp;*.bmp",
    ] {
        filter.extend(OsStr::new(part).encode_wide());
        filter.push(0);
    }
    filter.push(0);

    let title: Vec<u16> = OsStr::new("Выберите фон для Kuro (Фото, GIF или Видео)")
        .encode_wide()
        .chain(Some(0))
        .collect();

    let mut file_buf = vec![0u16; 1024];

    let mut ofn = OpenFileNameW {
        l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
        hwnd_owner: ptr::null_mut(),
        h_instance: ptr::null_mut(),
        lpstr_filter: filter.as_ptr(),
        lpstr_custom_filter: ptr::null_mut(),
        n_max_cust_filter: 0,
        n_filter_index: 1,
        lpstr_file: file_buf.as_mut_ptr(),
        n_max_file: file_buf.len() as u32,
        lpstr_file_title: ptr::null_mut(),
        n_max_file_title: 0,
        lpstr_initial_dir: ptr::null(),
        lpstr_title: title.as_ptr(),
        flags: OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER,
        n_file_offset: 0,
        n_file_extension: 0,
        lpstr_def_ext: ptr::null(),
        l_cust_data: 0,
        lpfn_hook: ptr::null_mut(),
        lp_template_name: ptr::null(),
        pv_reserved: ptr::null_mut(),
        dw_reserved: 0,
        flags_ex: 0,
    };

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let end = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    if end == 0 {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])))
}

#[cfg(not(windows))]
fn open_native_media_dialog() -> Option<PathBuf> {
    None
}

/// Opens the native Windows file picker and imports the chosen Photo, GIF, or Video into
/// `%APPDATA%\ov.fallen.kuro\wallpapers\`, returning a ready-to-stream `kuro-media` item.
pub async fn pick_and_import_wallpaper(
    app_data_dir: PathBuf,
) -> Result<Option<CustomMediaItem>, String> {
    let picked = tokio::task::spawn_blocking(open_native_media_dialog)
        .await
        .map_err(|e| e.to_string())?;

    let Some(src_path) = picked else {
        return Ok(None);
    };

    let meta = std::fs::metadata(&src_path)
        .map_err(|e| format!("Не удалось прочитать выбранный файл: {}", e))?;
    if meta.len() == 0 {
        return Err("Выбранный файл пуст".into());
    }
    if meta.len() > MAX_WALLPAPER_BYTES {
        return Err("Файл слишком большой (максимум 250 МБ)".into());
    }

    let ext = src_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    let Some((kind, _mime)) = classify_ext(&ext) else {
        return Err("Поддерживаются форматы: MP4, WebM, GIF, PNG, JPG, WebP, BMP".into());
    };

    let orig_stem = src_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Фон")
        .trim();
    let display_label: String = orig_stem.chars().take(26).collect();

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(1);
    let id = format!("custom_{}", ts);
    let filename = format!("{}.{}", id, ext);

    let dir = wallpapers_dir(&app_data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dest = dir.join(&filename);
    std::fs::copy(&src_path, &dest)
        .map_err(|e| format!("Ошибка копирования фона в профиль Kuro: {}", e))?;

    Ok(Some(CustomMediaItem {
        id,
        label: if display_label.is_empty() {
            "Свой фон".into()
        } else {
            display_label
        },
        kind: kind.to_string(),
        url: format!("http://kuro-media.localhost/{}", filename),
        filename,
    }))
}

pub fn delete_custom_wallpaper(app_data_dir: &Path, filename: &str) -> Result<(), String> {
    if filename.is_empty() {
        return Ok(());
    }
    if !is_safe_media_filename(filename) {
        return Err("Некорректное имя медиафайла".into());
    }
    let target = wallpapers_dir(app_data_dir).join(filename);
    if target.exists() {
        let _ = std::fs::remove_file(target);
    }
    Ok(())
}

/// Serves custom wallpapers (`Photo`, `GIF`, `MP4/WebM`) over `http://kuro-media.localhost/<file>`
/// with full HTTP `Range` (`206 Partial Content`) support so large live videos loop smoothly with zero RAM bloat.
pub fn handle_kuro_media_request(
    app_data_dir: &Path,
    req: Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    const MAX_FULL_GET_BYTES: u64 = 32 * 1024 * 1024;
    let allowed_origin = req
        .headers()
        .get("origin")
        .or_else(|| req.headers().get("Origin"))
        .and_then(|v| v.to_str().ok())
        .filter(|o| {
            matches!(
                *o,
                "http://tauri.localhost" | "https://tauri.localhost" | "tauri://localhost"
            )
        })
        .unwrap_or("http://tauri.localhost");

    let raw_path = req.uri().path().trim_start_matches('/');
    let decoded = url::form_urlencoded::parse(raw_path.as_bytes())
        .next()
        .map(|(k, _)| k.into_owned())
        .unwrap_or_else(|| raw_path.to_string());
    let filename = decoded.trim();

    if !is_safe_media_filename(filename) {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header("Access-Control-Allow-Origin", allowed_origin)
            .body(Vec::new())
            .unwrap();
    }

    let ext = Path::new(filename)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let Some((_kind, mime)) = classify_ext(ext) else {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header("Access-Control-Allow-Origin", allowed_origin)
            .body(Vec::new())
            .unwrap();
    };

    let full_path = wallpapers_dir(app_data_dir).join(filename);
    let Ok(mut file) = File::open(&full_path) else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header("Access-Control-Allow-Origin", allowed_origin)
            .body(Vec::new())
            .unwrap();
    };
    let Ok(meta) = file.metadata() else {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Vec::new())
            .unwrap();
    };
    let total_len = meta.len();
    if total_len == 0 {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Vec::new())
            .unwrap();
    }

    // Parse optional Range: bytes=start-end header for HTML5 <video> streaming
    let range_hdr = req
        .headers()
        .get("range")
        .or_else(|| req.headers().get("Range"))
        .and_then(|v| v.to_str().ok());

    if let Some(r_str) = range_hdr {
        if let Some(spec) = r_str.trim().strip_prefix("bytes=") {
            let mut parts = spec.splitn(2, '-');
            let start_s = parts.next().unwrap_or("").trim();
            let end_s = parts.next().unwrap_or("").trim();
            if let Ok(start) = start_s.parse::<u64>() {
                if start < total_len {
                    let max_end = (start + (MAX_RANGE_CHUNK as u64) - 1).min(total_len - 1);
                    let end = end_s
                        .parse::<u64>()
                        .map(|e| e.min(max_end))
                        .unwrap_or(max_end);
                    if end >= start {
                        let chunk_len = (end - start + 1) as usize;
                        let mut buf = vec![0u8; chunk_len];
                        if file.seek(SeekFrom::Start(start)).is_ok()
                            && file.read_exact(&mut buf).is_ok()
                        {
                            return Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header("Content-Type", mime)
                                .header("Accept-Ranges", "bytes")
                                .header("Access-Control-Allow-Origin", allowed_origin)
                                .header("Vary", "Origin")
                                .header(
                                    "Content-Range",
                                    format!("bytes {}-{}/{}", start, end, total_len),
                                )
                                .header("Content-Length", chunk_len.to_string())
                                .body(buf)
                                .unwrap();
                        }
                    }
                }
            }
        }
    }

    // Prevent non-Range GET on large video files from allocating >32 MB into heap
    if total_len > MAX_FULL_GET_BYTES {
        let end = ((MAX_RANGE_CHUNK as u64) - 1).min(total_len - 1);
        let chunk_len = (end + 1) as usize;
        let mut buf = vec![0u8; chunk_len];
        if file.read_exact(&mut buf).is_ok() {
            return Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header("Content-Type", mime)
                .header("Accept-Ranges", "bytes")
                .header("Access-Control-Allow-Origin", allowed_origin)
                .header("Vary", "Origin")
                .header("Content-Range", format!("bytes 0-{}/{}", end, total_len))
                .header("Content-Length", chunk_len.to_string())
                .body(buf)
                .unwrap();
        }
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Vec::new())
            .unwrap();
    }

    let mut buf = Vec::with_capacity(total_len as usize);
    if file.read_to_end(&mut buf).is_err() {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Vec::new())
            .unwrap();
    }

    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", mime)
        .header("Accept-Ranges", "bytes")
        .header("Access-Control-Allow-Origin", allowed_origin)
        .header("Vary", "Origin")
        .header("Cache-Control", "public, max-age=31536000")
        .header("Content-Length", buf.len().to_string())
        .body(buf)
        .unwrap()
}
