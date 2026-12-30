use std::path::{Component, PathBuf};
use url::Url;

const MAX_URL_LEN: usize = 8192;

const BLOCKED_SCHEMES: &[&str] = &[
    "javascript",
    "vbscript",
    "data",
    "file",
    "ms-msdt",
    "search-ms",
    "shell",
    "cmd",
    "mhtml",
    "jscript",
    "livescript",
    "blob",
    "ftp",
    "ws",
    "wss",
    "view-source",
    "res",
    "mk",
];

/// Validates any top-level navigation / bookmark / popup URL to prevent URI-handler exploits,
/// XSS injection (`javascript:`), local file access (`file://`), and Windows shell abuse (`ms-msdt:`).
pub fn validate_navigation_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err("URL превышает безопасный лимит длины (8192 символа)".into());
    }
    // Reject ALL ASCII control characters (including \t, \r, \n, \0, 0x01..=0x1F, 0x7F)
    // to prevent WHATWG scheme-stripping bypasses like `java\tscript:alert(1)` or `file\t://`.
    if trimmed.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err("Обнаружены запрещённые управляющие символы в URL".into());
    }

    let lower = trimmed.to_lowercase();
    if lower == "kuro://newtab"
        || lower == "about:blank"
        || lower.starts_with("about:blank#")
        || lower.starts_with("about:blank?")
    {
        return Ok(());
    }

    if let Some(colon) = lower.find(':') {
        let scheme = &lower[..colon];
        let looks_like_scheme = !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.');
        if looks_like_scheme {
            if BLOCKED_SCHEMES.contains(&scheme) {
                return Err(format!(
                    "Заблокирован опасный протокол «{}:» (защита Kuro Guard)",
                    scheme
                ));
            }
            if scheme == "about" {
                return Err("Из системных страниц about: разрешена только about:blank".into());
            }
            if scheme == "kuro" {
                return Err("Из системных страниц kuro:// разрешена только kuro://newtab".into());
            }
            if scheme != "http" && scheme != "https" {
                return Err(format!(
                    "Протокол «{}:» запрещён политикой безопасности Kuro",
                    scheme
                ));
            }
        }
        // Also parse via WHATWG Url::parse whenever ':' appears to catch obfuscated schemes
        if let Ok(parsed) = Url::parse(trimmed) {
            let s = parsed.scheme();
            if s != "http" && s != "https" {
                return Err(format!(
                    "Протокол «{}:» запрещён политикой безопасности Kuro",
                    s
                ));
            }
            if parsed.host_str().is_none_or(|h| h.is_empty()) {
                return Err("Отсутствует хост в URL".into());
            }
        } else if lower.starts_with("http://") || lower.starts_with("https://") {
            return Err("Некорректный формат URL".into());
        }
    }
    Ok(())
}

/// Validates URLs observed inside WebView2 navigation and popup callbacks (`on_navigation`,
/// `on_new_window`, `open_or_navigate_site`). In addition to top-level `http`/`https`/`about:blank`,
/// this permits safe browser-internal video/iframe/player URLs (`about:srcdoc`, `blob:https://...`,
/// `blob:http://...`) while still blocking `javascript:`, `data:`, `file:`, Windows shell handlers,
/// and control-character obfuscation.
pub fn validate_webview_navigation_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err("URL превышает безопасный лимит длины (8192 символа)".into());
    }
    if trimmed.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err("Обнаружены запрещённые управляющие символы в URL".into());
    }

    let lower = trimmed.to_lowercase();
    if lower == "kuro://newtab"
        || lower == "about:blank"
        || lower.starts_with("about:blank#")
        || lower.starts_with("about:blank?")
        || lower == "about:srcdoc"
    {
        return Ok(());
    }

    if let Some(inner) = trimmed
        .strip_prefix("blob:")
        .or_else(|| trimmed.strip_prefix("BLOB:"))
        .or_else(|| {
            if lower.starts_with("blob:") {
                Some(&trimmed[5..])
            } else {
                None
            }
        })
    {
        if let Ok(parsed_inner) = Url::parse(inner) {
            let s = parsed_inner.scheme();
            if (s == "http" || s == "https")
                && parsed_inner.host_str().is_some_and(|h| !h.is_empty())
            {
                return Ok(());
            }
        }
        return Err("Разрешены только blob:-ресурсы для http/https-источников".into());
    }

    validate_navigation_url(trimmed)
}

/// Returns true if a hostname belongs to loopback / local LAN (exempt from forced HTTPS upgrade).
pub fn is_local_host(host: &str) -> bool {
    let h = host.trim().to_lowercase();
    h == "localhost"
        || h == "127.0.0.1"
        || h.starts_with("127.")
        || h == "0.0.0.0"
        || h == "::1"
        || h == "[::1]"
        || h.ends_with(".local")
        || h.ends_with(".localhost")
        || h.starts_with("192.168.")
        || h.starts_with("10.")
        || (h.starts_with("172.")
            && h.split('.')
                .nth(1)
                .and_then(|o| o.parse::<u8>().ok())
                .is_some_and(|n| (16..=31).contains(&n)))
}

/// Automatically upgrades `http://` -> `https://` on public websites when HTTPS-Only mode is ON.
pub fn upgrade_to_https_if_needed(url_str: &str, https_only: bool) -> String {
    if !https_only || url_str.len() < 7 || !url_str[..7].eq_ignore_ascii_case("http://") {
        return url_str.to_string();
    }
    if let Ok(mut parsed) = Url::parse(url_str) {
        if let Some(host) = parsed.host_str() {
            if !is_local_host(host) && parsed.set_scheme("https").is_ok() {
                return parsed.to_string();
            }
        }
    }
    url_str.to_string()
}

/// Validates external HTTP/HTTPS endpoints (Sync API, custom AI Base URL) against CRLF/SSRF abuse.
pub fn validate_http_endpoint(raw: &str, field_name: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(format!("{}: некорректная длина URL", field_name));
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(format!("{}: обнаружена CRLF/Null-инъекция", field_name));
    }
    let parsed = Url::parse(trimmed).map_err(|_| format!("{}: некорректный URL", field_name))?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(format!(
            "{}: допускаются только HTTP/HTTPS адреса",
            field_name
        ));
    }
    if parsed.host_str().is_none_or(|h| h.is_empty()) {
        return Err(format!("{}: не указан хост", field_name));
    }
    Ok(parsed)
}

/// Validates a proxy/VPN hostname or IP against credential/path/header injection.
pub fn validate_proxy_host(host: &str) -> Result<String, String> {
    let h = host.trim();
    if h.is_empty() || h.len() > 255 {
        return Err("Некорректный хост прокси/VPN".into());
    }
    if h.bytes().any(|b| {
        b <= 0x20 || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b';' | b'"' | b'\'')
    }) {
        return Err("Хост прокси/VPN содержит запрещённые символы".into());
    }
    Ok(h.to_string())
}

/// Validates user text payloads to prevent null-byte injection and storage DoS.
pub fn validate_text_bounds(text: &str, max_len: usize, field_name: &str) -> Result<(), String> {
    if text.len() > max_len {
        return Err(format!(
            "{}: превышен лимит длины ({} байт)",
            field_name, max_len
        ));
    }
    if text.bytes().any(|b| b == 0) {
        return Err(format!("{}: обнаружен нулевой байт", field_name));
    }
    Ok(())
}

fn check_local_path_syntax(trimmed: &str, err_label: &str) -> Result<PathBuf, String> {
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(format!("Некорректный {}", err_label));
    }
    if trimmed.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(format!("{} содержит запрещённые управляющие символы", err_label));
    }
    // Reject UNC network paths (\\server\share or //server/share)
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("Сетевые UNC-пути запрещены политикой безопасности Kuro".into());
    }
    // Reject Windows NTFS Alternate Data Streams (colon anywhere past alphabetic drive prefix "C:")
    let bytes = trimmed.as_bytes();
    let after_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &trimmed[2..]
    } else {
        trimmed
    };
    if after_drive.contains(':') {
        return Err("Заблокирован путь с NTFS Alternate Data Stream".into());
    }
    let p = PathBuf::from(trimmed);
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("Заблокирована попытка обхода каталогов (..)".into());
        }
    }
    Ok(p)
}

fn require_in_any_root(target_canon: &PathBuf, roots: &[PathBuf], err_msg: &str) -> Result<(), String> {
    let mut checked_any = false;
    for root in roots {
        if let Ok(rc) = std::fs::canonicalize(root) {
            checked_any = true;
            if target_canon.starts_with(&rc) {
                return Ok(());
            }
        }
    }
    if !checked_any {
        return Err("Не удалось проверить разрешённый каталог хранения файлов".into());
    }
    Err(err_msg.to_string())
}

/// Validates a downloaded file path against path traversal (`..`), control bytes, UNC paths,
/// Windows NTFS Alternate Data Streams (`file.txt:evil.exe`), and verifies Downloads containment (fail-closed).
pub fn validate_download_path(path: &str, require_in_downloads: bool) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    let p = check_local_path_syntax(trimmed, "путь к файлу")?;

    if !p.exists() {
        return Err("Файл не найден на диске".into());
    }

    let canon = std::fs::canonicalize(&p).map_err(|_| "Не удалось проверить путь файла".to_string())?;
    if require_in_downloads {
        let home = std::env::var("USERPROFILE")
            .map_err(|_| "Не удалось определить каталог профиля для проверки пути".to_string())?;
        let dl_root = PathBuf::from(home).join("Downloads");
        require_in_any_root(
            &canon,
            &[dl_root],
            "Операция разрешена только для файлов внутри папки «Загрузки»",
        )?;
    }
    Ok(canon)
}

/// Validates a file path for «Показать в папке» (`show_in_folder`) — strictly restricted to
/// `%USERPROFILE%\Downloads` or `%USERPROFILE%\Pictures\Kuro Screenshots` (fail-closed).
pub fn validate_openable_folder_path(path: &str) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    let p = check_local_path_syntax(trimmed, "путь к файлу")?;
    if !p.exists() {
        return Err("Файл не найден на диске".into());
    }
    let canon = std::fs::canonicalize(&p).map_err(|_| "Не удалось проверить путь файла".to_string())?;
    let home = std::env::var("USERPROFILE")
        .map_err(|_| "Не удалось определить каталог профиля для проверки пути".to_string())?;
    let home_pb = PathBuf::from(home);
    let allowed = [
        home_pb.join("Downloads"),
        home_pb.join("Pictures").join("Kuro Screenshots"),
    ];
    require_in_any_root(
        &canon,
        &allowed,
        "Открытие в проводнике разрешено только для папок «Загрузки» и «Kuro Screenshots»",
    )?;
    Ok(canon)
}

/// Validates a PNG screenshot path against path traversal (`..`), control bytes, UNC paths,
/// NTFS Alternate Data Streams, non-PNG extensions, and restricts containment to
/// `%USERPROFILE%\Pictures\Kuro Screenshots` or `%USERPROFILE%\Downloads` (fail-closed).
pub fn validate_screenshot_path(path: &str, must_exist: bool) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    let p = check_local_path_syntax(trimmed, "путь к скриншоту")?;

    let is_png = p
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("png"))
        .unwrap_or(false);
    if !is_png {
        return Err("Разрешены только PNG-скриншоты".into());
    }

    let target_canon = if must_exist {
        if !p.is_file() {
            return Err("Файл скриншота не найден на диске".into());
        }
        std::fs::canonicalize(&p).map_err(|_| "Не удалось проверить путь к скриншоту".to_string())?
    } else {
        let parent = p
            .parent()
            .ok_or_else(|| "Некорректная папка для сохранения скриншота".to_string())?;
        let fname = p
            .file_name()
            .ok_or_else(|| "Некорректное имя файла скриншота".to_string())?;
        let parent_canon = std::fs::canonicalize(parent)
            .map_err(|_| "Целевая папка скриншотов недоступна".to_string())?;
        parent_canon.join(fname)
    };

    let home = std::env::var("USERPROFILE")
        .map_err(|_| "Не удалось определить каталог профиля для проверки пути".to_string())?;
    let home_pb = PathBuf::from(home);
    let allowed_roots = [
        home_pb.join("Pictures").join("Kuro Screenshots"),
        home_pb.join("Downloads"),
    ];
    require_in_any_root(
        &target_canon,
        &allowed_roots,
        "Скриншоты разрешены только внутри папок «Изображения\\Kuro Screenshots» или «Загрузки»",
    )?;

    Ok(target_canon)
}

/// Generates the WebRTC Lockdown Protection init script injected into child web tabs
/// ONLY when explicit Lockdown Mode is active.
/// Normal Privacy Shield relies on clean WebView2 network-level AdBlock/tracker blocking
/// (`adblock_engine.rs`) + HTTPS-Only upgrades without monkey-patching `navigator.webdriver`,
/// `navigator` own-properties, or `CanvasRenderingContext2D.prototype.getImageData` (which
/// breaks video/DRM players and triggers fingerprint-masking / bot false positives).
pub fn build_privacy_shield_script(_privacy_shield: bool, lockdown: bool) -> String {
    if !lockdown {
        return String::new();
    }
    r#"(function () {
  if (window.__kuroLockdownRtcApplied) return;
  window.__kuroLockdownRtcApplied = true;

  // Lockdown WebRTC Local-IP Leak Protection (relay-only + strips private LAN ICE candidates)
  try {
    const isPrivateCandidate = (cand) => {
      if (!cand) return false;
      const s = String(cand);
      return /\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|fc[0-9a-f]{2}:|fe80:|[0-9a-f-]{20,}\.local)\b/i.test(s)
        || /\btyp\s+host\b/i.test(s);
    };
    const wrapRTC = (OrigRTC) => {
      if (typeof OrigRTC !== 'function') return OrigRTC;
      const WrappedRTC = function (cfg, constraints) {
        const safeCfg = Object.assign({}, cfg || {});
        safeCfg.iceTransportPolicy = 'relay';
        const pc = new OrigRTC(safeCfg, constraints);
        const origAddListener = pc.addEventListener.bind(pc);
        pc.addEventListener = function (type, listener, opts) {
          if (type === 'icecandidate' && typeof listener === 'function') {
            return origAddListener(type, function (ev) {
              if (ev && ev.candidate && isPrivateCandidate(ev.candidate.candidate)) return;
              return listener.call(this, ev);
            }, opts);
          }
          return origAddListener(type, listener, opts);
        };
        try {
          const desc = Object.getOwnPropertyDescriptor(OrigRTC.prototype, 'onicecandidate');
          if (desc && desc.set) {
            Object.defineProperty(pc, 'onicecandidate', {
              configurable: true,
              get: () => desc.get ? desc.get.call(pc) : null,
              set: (fn) => {
                if (typeof fn !== 'function') { desc.set.call(pc, fn); return; }
                desc.set.call(pc, function (ev) {
                  if (ev && ev.candidate && isPrivateCandidate(ev.candidate.candidate)) return;
                  return fn.call(this, ev);
                });
              }
            });
          }
        } catch (_) {}
        return pc;
      };
      WrappedRTC.prototype = OrigRTC.prototype;
      try { Object.setPrototypeOf(WrappedRTC, OrigRTC); } catch (_) {}
      return WrappedRTC;
    };
    if (window.RTCPeerConnection) window.RTCPeerConnection = wrapRTC(window.RTCPeerConnection);
    if (window.webkitRTCPeerConnection) window.webkitRTCPeerConnection = wrapRTC(window.webkitRTCPeerConnection);
  } catch (_) {}
})();"#.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_dangerous_uri_schemes_and_allows_web() {
        assert!(validate_navigation_url("https://github.com/tauri-apps").is_ok());
        assert!(validate_navigation_url("kuro://newtab").is_ok());
        assert!(validate_navigation_url("about:blank").is_ok());
        assert!(validate_navigation_url("about:blank#player").is_ok());
        assert!(validate_navigation_url("javascript:alert(1)").is_err());
        assert!(validate_navigation_url("JAVASCRIPT:void(0)").is_err());
        assert!(validate_navigation_url("java\tscript:alert(1)").is_err());
        assert!(validate_navigation_url("file\t:///C:/Windows/win.ini").is_err());
        assert!(validate_navigation_url("about:srcdoc").is_err());
        assert!(validate_navigation_url("kuro://settings-exploit").is_err());
        assert!(validate_navigation_url("file:///C:/Windows/System32/cmd.exe").is_err());
        assert!(validate_navigation_url("ms-msdt:/id PCWDiagnostic").is_err());
        assert!(validate_navigation_url("search-ms:query=test").is_err());
        assert!(validate_navigation_url("data:text/html,<script>alert(1)</script>").is_err());
        assert!(validate_navigation_url("https://ok.com\r\nX-Evil: 1").is_err());
    }

    #[test]
    fn webview_navigation_allows_about_blank_srcdoc_and_http_blobs_only() {
        assert!(validate_webview_navigation_url("about:blank").is_ok());
        assert!(validate_webview_navigation_url("about:blank#blocked").is_ok());
        assert!(validate_webview_navigation_url("about:srcdoc").is_ok());
        assert!(validate_webview_navigation_url("blob:https://cdn.example.com/1234-5678").is_ok());
        assert!(validate_webview_navigation_url("blob:http://localhost:8080/video").is_ok());
        assert!(validate_webview_navigation_url("blob:javascript:alert(1)").is_err());
        assert!(validate_webview_navigation_url("blob:file:///C:/Windows/win.ini").is_err());
        assert!(validate_webview_navigation_url("javascript:alert(1)").is_err());
        assert!(validate_webview_navigation_url("data:text/html,<script>alert(1)</script>").is_err());
        assert!(validate_webview_navigation_url("file:///C:/Windows/System32/cmd.exe").is_err());
    }

    #[test]
    fn privacy_shield_does_not_tamper_with_navigator_or_canvas() {
        assert!(build_privacy_shield_script(true, false).is_empty());
        assert!(build_privacy_shield_script(false, false).is_empty());
        let lock = build_privacy_shield_script(true, true);
        assert!(lock.contains("iceTransportPolicy"));
        assert!(!lock.contains("webdriver"));
        assert!(!lock.contains("getImageData"));
    }

    #[test]
    fn https_only_upgrades_public_but_keeps_localhost() {
        assert_eq!(
            upgrade_to_https_if_needed("http://example.com/path?a=1", true),
            "https://example.com/path?a=1"
        );
        assert_eq!(
            upgrade_to_https_if_needed("HTTP://example.com/path?a=1", true),
            "https://example.com/path?a=1"
        );
        assert_eq!(
            upgrade_to_https_if_needed("http://localhost:3000/api", true),
            "http://localhost:3000/api"
        );
        assert_eq!(
            upgrade_to_https_if_needed("http://192.168.1.10/", true),
            "http://192.168.1.10/"
        );
        assert_eq!(
            upgrade_to_https_if_needed("http://127.0.0.2:8080/api", true),
            "http://127.0.0.2:8080/api"
        );
        assert_eq!(
            upgrade_to_https_if_needed("http://0.0.0.0:8000/", true),
            "http://0.0.0.0:8000/"
        );
        assert!(is_local_host("127.0.0.1"));
        assert!(is_local_host("127.1.2.3"));
        assert!(is_local_host("0.0.0.0"));
        assert!(is_local_host("[::1]"));
        assert!(is_local_host("172.16.0.1"));
        assert!(!is_local_host("172.32.0.1"));
        assert!(!is_local_host("example.com"));
        assert_eq!(
            upgrade_to_https_if_needed("http://example.com/", false),
            "http://example.com/"
        );
    }

    #[test]
    fn validates_proxy_host_and_rejects_traversal() {
        assert!(validate_proxy_host("185.199.108.153").is_ok());
        assert!(validate_proxy_host("proxy.example.org").is_ok());
        assert!(validate_proxy_host("evil.com@good.com").is_err());
        assert!(validate_proxy_host("127.0.0.1/path").is_err());
        assert!(validate_download_path("C:\\Users\\home\\Downloads\\..\\secret.txt", true).is_err());
        assert!(validate_download_path("C:\\Users\\home\\Downloads\\file.txt:evil.exe", true).is_err());
        assert!(validate_download_path("\\\\attacker\\share\\payload.exe", true).is_err());
        assert!(validate_download_path("1:evil.exe", true).is_err());
        assert!(validate_openable_folder_path("C:\\Windows\\System32\\notepad.exe").is_err());
    }

    #[test]
    fn validates_screenshot_path_safely() {
        assert!(validate_screenshot_path("", false).is_err());
        assert!(validate_screenshot_path("C:\\Windows\\System32\\calc.exe", false).is_err());
        assert!(validate_screenshot_path("C:\\Users\\home\\Downloads\\..\\evil.png", false).is_err());
        assert!(validate_screenshot_path("C:\\Users\\home\\Downloads\\shot.png:evil.exe", false).is_err());
        assert!(validate_screenshot_path("C:\\Users\\home\\Downloads\\shot.jpg", false).is_err());

        if let Ok(home) = std::env::var("USERPROFILE") {
            let dl = PathBuf::from(&home).join("Downloads");
            if dl.exists() {
                let good = dl.join("kuro-20261229-120000.png");
                assert!(validate_screenshot_path(&good.to_string_lossy(), false).is_ok());
            }
            let outside = PathBuf::from(&home).join("kuro-outside.png");
            assert!(validate_screenshot_path(&outside.to_string_lossy(), false).is_err());
        }
    }
}
