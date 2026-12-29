use crate::hardening;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_UPDATE_SOURCE: &str = "fallen-ov/kuro-browser";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct UpdateCheckResult {
    pub configured: bool,
    pub available: bool,
    pub current_version: String,
    pub latest_version: String,
    pub notes: String,
    pub download_url: String,
    pub asset_kind: String, // "msi" | "exe"
    pub sha256: String,
    pub source_used: String,
}

#[derive(Serialize, Clone)]
pub struct UpdateProgressPayload {
    pub stage: String, // "downloading" | "verifying" | "installing" | "error"
    pub percent: u32,
    pub received_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub message: String,
}

pub fn parse_semver(ver: &str) -> Option<(u64, u64, u64)> {
    let clean = ver
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .split(['-', '+'])
        .next()?
        .trim();
    if clean.is_empty() {
        return None;
    }
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(remote: &str, current: &str) -> bool {
    match (parse_semver(remote), parse_semver(current)) {
        (Some(r), Some(c)) => r.cmp(&c) == Ordering::Greater,
        _ => false,
    }
}

/// Resolves user input (`owner/repo`, `https://github.com/owner/repo`, or direct `https://.../kuro-update.json`)
/// into `(is_github_releases_api, resolved_https_url)`.
pub fn resolve_update_endpoint(raw: &str) -> Result<(bool, String), String> {
    let s = raw.trim().trim_end_matches('/');
    if s.is_empty() {
        return Err("Канал обновлений не задан".into());
    }

    // Case 1: Shorthand "owner/repo"
    if !s.contains("://") {
        let segs: Vec<&str> = s.split('/').filter(|p| !p.is_empty()).collect();
        if segs.len() == 2
            && segs.iter().all(|p| {
                p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
        {
            return Ok((
                true,
                format!(
                    "https://api.github.com/repos/{}/{}/releases/latest",
                    segs[0], segs[1]
                ),
            ));
        }
        return Err("Укажите GitHub-репозиторий (ник/репозиторий) или HTTPS-ссылку на kuro-update.json".into());
    }

    let parsed = hardening::validate_http_endpoint(s, "URL обновлений")?;
    let host = parsed.host_str().unwrap_or("").to_lowercase();

    // Case 2: https://github.com/owner/repo (or /releases)
    if host == "github.com" || host == "www.github.com" {
        let segs: Vec<&str> = parsed
            .path()
            .split('/')
            .filter(|p| !p.is_empty())
            .collect();
        if segs.len() >= 2 && !parsed.path().ends_with(".json") {
            return Ok((
                true,
                format!(
                    "https://api.github.com/repos/{}/{}/releases/latest",
                    segs[0], segs[1]
                ),
            ));
        }
    }

    if host == "api.github.com" && parsed.path().contains("/releases") {
        return Ok((true, s.to_string()));
    }

    // Case 3: Direct JSON manifest URL (GitHub Raw, Gist, Cloudflare, Supabase, etc.)
    Ok((false, s.to_string()))
}

/// Discovers the configured update source from DB settings, an optional `kuro-update-channel.txt`
/// file placed next to `kuro.exe`, or the built-in official GitHub repository `fallen-ov/kuro-browser`.
pub fn discover_update_source(db_setting: Option<&str>) -> String {
    if let Some(s) = db_setting {
        if !s.trim().is_empty() {
            return s.trim().to_string();
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sidecar = dir.join("kuro-update-channel.txt");
            if let Ok(txt) = std::fs::read_to_string(sidecar) {
                let t = txt.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
    }
    DEFAULT_UPDATE_SOURCE.to_string()
}

pub async fn check_for_updates(raw_source: &str) -> Result<UpdateCheckResult, String> {
    let trimmed = raw_source.trim();
    if trimmed.is_empty() {
        return Ok(UpdateCheckResult {
            configured: false,
            available: false,
            current_version: CURRENT_VERSION.to_string(),
            latest_version: CURRENT_VERSION.to_string(),
            notes: String::new(),
            download_url: String::new(),
            asset_kind: String::new(),
            sha256: String::new(),
            source_used: String::new(),
        });
    }

    let (is_gh, endpoint) = resolve_update_endpoint(trimmed)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("KuroBrowser-Updater/1.0")
        .build()
        .map_err(|e| e.to_string())?;

    let mut req = client.get(&endpoint);
    if is_gh {
        req = req.header("Accept", "application/vnd.github+json");
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Не удалось связаться с сервером обновлений: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Сервер обновлений вернул HTTP {} (проверьте наличие релиза)",
            resp.status().as_u16()
        ));
    }

    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| "Некорректный JSON ответа сервера обновлений".to_string())?;

    if is_gh {
        let tag = val["tag_name"].as_str().unwrap_or("").trim();
        let latest = tag.trim_start_matches(['v', 'V']).to_string();
        if parse_semver(&latest).is_none() {
            return Err("В GitHub Release не найден корректный тег версии (напр. v1.0.1)".into());
        }
        let notes = val["body"].as_str().unwrap_or("").trim().to_string();

        let mut msi_url = String::new();
        let mut exe_url = String::new();
        let mut sums_url = String::new();

        if let Some(assets) = val["assets"].as_array() {
            for a in assets {
                let name = a["name"].as_str().unwrap_or("").to_lowercase();
                let dl = a["browser_download_url"].as_str().unwrap_or("").trim();
                if dl.is_empty() {
                    continue;
                }
                if name.ends_with(".msi") && msi_url.is_empty() {
                    msi_url = dl.to_string();
                } else if name.ends_with(".exe") && exe_url.is_empty() {
                    exe_url = dl.to_string();
                } else if name == "sha256sums.txt" {
                    sums_url = dl.to_string();
                }
            }
        }

        let (download_url, asset_kind) = if !msi_url.is_empty() {
            (msi_url, "msi".to_string())
        } else if !exe_url.is_empty() {
            (exe_url, "exe".to_string())
        } else {
            return Err("В релизе GitHub не найден файл установщика (.msi или .exe)".into());
        };

        // Optional SHA-256 lookup from SHA256SUMS.txt asset if attached to GitHub Release
        let mut sha256 = String::new();
        if !sums_url.is_empty() {
            if let Ok(sr) = client.get(&sums_url).send().await {
                if let Ok(stxt) = sr.text().await {
                    for line in stxt.lines() {
                        let lower = line.to_lowercase();
                        if (asset_kind == "msi" && lower.contains(".msi"))
                            || (asset_kind == "exe" && lower.contains(".exe"))
                        {
                            if let Some(hash_tok) = lower.split_whitespace().next() {
                                if hash_tok.len() == 64
                                    && hash_tok.bytes().all(|b| b.is_ascii_hexdigit())
                                {
                                    sha256 = hash_tok.to_string();
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        let available = is_newer_version(&latest, CURRENT_VERSION);
        Ok(UpdateCheckResult {
            configured: true,
            available,
            current_version: CURRENT_VERSION.to_string(),
            latest_version: latest,
            notes,
            download_url,
            asset_kind,
            sha256,
            source_used: trimmed.to_string(),
        })
    } else {
        let latest = val["version"]
            .as_str()
            .unwrap_or("")
            .trim()
            .trim_start_matches(['v', 'V'])
            .to_string();
        if parse_semver(&latest).is_none() {
            return Err("В манифесте обновления отсутствует корректное поле version".into());
        }
        let notes = val["notes"].as_str().unwrap_or("").trim().to_string();
        let msi_url = val["msi_url"].as_str().unwrap_or("").trim();
        let exe_url = val["exe_url"]
            .as_str()
            .or_else(|| val["url"].as_str())
            .unwrap_or("")
            .trim();
        let (download_url, asset_kind) = if !msi_url.is_empty() {
            (msi_url.to_string(), "msi".to_string())
        } else if !exe_url.is_empty() {
            (exe_url.to_string(), "exe".to_string())
        } else {
            return Err("В манифесте не указан msi_url или exe_url".into());
        };
        let sha256 = if asset_kind == "msi" {
            val["msi_sha256"]
                .as_str()
                .or_else(|| val["sha256"].as_str())
                .unwrap_or("")
                .trim()
                .to_lowercase()
        } else {
            val["exe_sha256"]
                .as_str()
                .or_else(|| val["sha256"].as_str())
                .unwrap_or("")
                .trim()
                .to_lowercase()
        };

        let available = is_newer_version(&latest, CURRENT_VERSION);
        Ok(UpdateCheckResult {
            configured: true,
            available,
            current_version: CURRENT_VERSION.to_string(),
            latest_version: latest,
            notes,
            download_url,
            asset_kind,
            sha256,
            source_used: trimmed.to_string(),
        })
    }
}

/// Streams the update package (`.msi` or `.exe`) into user-private `app_data_dir/updates`,
/// verifies magic header & SHA-256 (fail-closed on invalid/mismatched checksum),
/// launches the Windows update installer automatically, and closes the old Kuro instance.
pub async fn download_and_install_update(
    app: AppHandle,
    app_data_dir: PathBuf,
    download_url: String,
    asset_kind: String,
    expected_sha256: String,
) -> Result<(), String> {
    let parsed = hardening::validate_http_endpoint(&download_url, "Ссылка загрузки обновления")?;
    let host = parsed.host_str().unwrap_or("");
    if parsed.scheme() != "https" && !hardening::is_local_host(host) {
        return Err("Загрузка обновлений разрешена только по защищённому протоколу HTTPS".into());
    }

    let exp = expected_sha256.trim().to_lowercase();
    if !exp.is_empty() && (exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err("Некорректный формат контрольной суммы SHA-256 обновления".into());
    }

    let is_msi = asset_kind.eq_ignore_ascii_case("msi")
        || parsed.path().to_lowercase().ends_with(".msi");
    let ext = if is_msi { "msi" } else { "exe" };

    let upd_dir = app_data_dir.join("updates");
    std::fs::create_dir_all(&upd_dir).map_err(|e| e.to_string())?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let dest_path: PathBuf = upd_dir.join(format!(
        "Kuro-Update-{}-{}.{}",
        std::process::id(),
        stamp,
        ext
    ));

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .user_agent("KuroBrowser-Updater/1.0")
        .build()
        .map_err(|e| e.to_string())?;

    let mut resp = client
        .get(&download_url)
        .send()
        .await
        .map_err(|e| format!("Ошибка загрузки обновления: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Не удалось скачать файл обновления (HTTP {})",
            resp.status().as_u16()
        ));
    }

    let total = resp.content_length().unwrap_or(0);
    let file = File::create(&dest_path)
        .map_err(|e| format!("Не удалось создать временный файл обновления: {}", e))?;
    let mut writer = BufWriter::with_capacity(256 * 1024, file);
    let mut hasher = Sha256::new();

    let mut received: u64 = 0;
    let mut header_prefix: Vec<u8> = Vec::with_capacity(8);
    let started = Instant::now();
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if header_prefix.len() < 8 {
                    let take = (8 - header_prefix.len()).min(chunk.len());
                    header_prefix.extend_from_slice(&chunk[..take]);
                }
                writer
                    .write_all(&chunk)
                    .map_err(|e| format!("Ошибка записи обновления на диск: {}", e))?;
                hasher.update(&chunk);
                received += chunk.len() as u64;

                if last_emit.elapsed() >= Duration::from_millis(100) {
                    last_emit = Instant::now();
                    let elapsed = started.elapsed().as_secs_f64().max(0.05);
                    let speed_bps = (received as f64 / elapsed) as u64;
                    let pct = if total > 0 {
                        ((received as f64 / total as f64) * 100.0).round() as u32
                    } else {
                        50
                    };
                    let _ = app.emit(
                        "kuro-update-progress",
                        UpdateProgressPayload {
                            stage: "downloading".into(),
                            percent: pct.min(99),
                            received_bytes: received,
                            total_bytes: total,
                            speed_bps,
                            message: "Скачиваю обновление Kuro...".into(),
                        },
                    );
                }
            }
            Ok(None) => break,
            Err(e) => return Err(format!("Обрыв загрузки обновления: {}", e)),
        }
    }
    writer.flush().map_err(|e| e.to_string())?;
    drop(writer);

    // 1. Verify binary magic bytes (prevent executing HTML error pages!)
    if is_msi {
        if header_prefix.len() < 4 || header_prefix[..4] != [0xD0, 0xCF, 0x11, 0xE0] {
            let _ = std::fs::remove_file(&dest_path);
            return Err("Скачанный файл не является валидным установщиком Windows (.msi)".into());
        }
    } else if header_prefix.len() < 2 || header_prefix[..2] != [b'M', b'Z'] {
        let _ = std::fs::remove_file(&dest_path);
        return Err("Скачанный файл не является валидным приложением Windows (.exe)".into());
    }

    // 2. Verify SHA-256 checksum if provided
    let _ = app.emit(
        "kuro-update-progress",
        UpdateProgressPayload {
            stage: "verifying".into(),
            percent: 100,
            received_bytes: received,
            total_bytes: total.max(received),
            speed_bps: 0,
            message: "Проверяю контрольную сумму SHA-256...".into(),
        },
    );

    let digest = hasher.finalize();
    let mut actual_sha = String::with_capacity(64);
    for b in digest {
        actual_sha.push_str(&format!("{:02x}", b));
    }

    if !exp.is_empty() && exp != actual_sha {
        let _ = std::fs::remove_file(&dest_path);
        return Err("Ошибка проверки SHA-256: хэш обновления не совпадает!".into());
    }

    // 3. Launch installer / self-updater and exit current Kuro
    let _ = app.emit(
        "kuro-update-progress",
        UpdateProgressPayload {
            stage: "installing".into(),
            percent: 100,
            received_bytes: received,
            total_bytes: total.max(received),
            speed_bps: 0,
            message: "Запускаю установку обновления и перезапускаю Kuro...".into(),
        },
    );

    let dest_str = dest_path.to_string_lossy().to_string();
    #[cfg(windows)]
    {
        if is_msi {
            std::process::Command::new("msiexec.exe")
                .args(["/i", &dest_str, "/passive", "AUTOLAUNCHAPP=1"])
                .spawn()
                .map_err(|e| format!("Не удалось запустить msiexec: {}", e))?;
        } else {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            let cur_exe = std::env::current_exe()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let pid = std::process::id();
            let ps_script = format!(
                "for ($i=0; $i -lt 30; $i++) {{ if (-not (Get-Process -Id {pid} -ErrorAction SilentlyContinue)) {{ break }}; Start-Sleep -Milliseconds 250 }}; \
                 try {{ Copy-Item -Force -LiteralPath '{src}' -Destination '{dst}'; Start-Process -FilePath '{dst}' }} \
                 catch {{ Start-Process -FilePath '{src}' }}",
                pid = pid,
                src = dest_str.replace('\'', "''"),
                dst = cur_exe.replace('\'', "''")
            );
            std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_script])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| format!("Не удалось запустить автообновление EXE: {}", e))?;
        }
    }

    let app_exit = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(450)).await;
        app_exit.exit(0);
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_and_resolves_github_repo_endpoints() {
        assert!(is_newer_version("1.0.1", "1.0.0"));
        assert!(is_newer_version("v1.2.0", "1.1.9"));
        assert!(!is_newer_version("1.0.0", "1.0.0"));
        assert!(!is_newer_version("0.9.9", "1.0.0"));

        let (is_gh1, url1) = resolve_update_endpoint("fallen/kuro-browser").unwrap();
        assert!(is_gh1);
        assert_eq!(
            url1,
            "https://api.github.com/repos/fallen/kuro-browser/releases/latest"
        );

        let (is_gh2, url2) =
            resolve_update_endpoint("https://github.com/fallen/kuro-browser/releases").unwrap();
        assert!(is_gh2);
        assert_eq!(
            url2,
            "https://api.github.com/repos/fallen/kuro-browser/releases/latest"
        );

        let (is_gh3, url3) =
            resolve_update_endpoint("https://example.com/kuro-update.json").unwrap();
        assert!(!is_gh3);
        assert_eq!(url3, "https://example.com/kuro-update.json");
    }
}
