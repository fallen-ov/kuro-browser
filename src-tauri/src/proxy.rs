use crate::hardening;
use crate::storage::ProxyProfile;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use url::Url;

#[derive(Serialize, Clone)]
pub struct ProxyTestResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub exit_ip: String,
    pub country: String,
    pub message: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct FreeNetworkNode {
    pub id: String,
    pub name: String,
    pub kind: String,   // "proxy" | "vpn"
    pub scheme: String, // "socks5" | "http" | "https"
    pub host: String,
    pub port: u16,
    pub country_code: String,
    pub country_name: String,
    pub anonymity: String,
    pub latency_ms: u64,
    pub source: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct VpnGateServer {
    pub hostname: String,
    pub ip: String,
    pub country_long: String,
    pub country_short: String,
    pub ping_ms: u64,
    pub speed_mbps: f64,
    pub sessions: u64,
    pub openvpn_b64: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct FreeVpnDirectory {
    pub browser_nodes: Vec<FreeNetworkNode>,
    pub vpngate_servers: Vec<VpnGateServer>,
    pub fetched_at: i64,
}

fn country_name_ru(code: &str) -> String {
    match code.trim().to_uppercase().as_str() {
        "US" => "США",
        "DE" => "Германия",
        "NL" => "Нидерланды",
        "GB" | "UK" => "Великобритания",
        "FR" => "Франция",
        "FI" => "Финляндия",
        "SE" => "Швеция",
        "CH" => "Швейцария",
        "PL" => "Польша",
        "CA" => "Канада",
        "JP" => "Япония",
        "SG" => "Сингапур",
        "KR" => "Южная Корея",
        "UA" => "Украина",
        "CZ" => "Чехия",
        "AT" => "Австрия",
        "IT" => "Италия",
        "ES" => "Испания",
        "NO" => "Норвегия",
        "RO" => "Румыния",
        "TR" => "Турция",
        "BR" => "Бразилия",
        "IN" => "Индия",
        "AU" => "Австралия",
        "HK" => "Гонконг",
        "ID" => "Индонезия",
        "VN" => "Вьетнам",
        "TH" => "Таиланд",
        "MX" => "Мексика",
        other if !other.is_empty() => return other.to_string(),
        _ => "Мир",
    }
    .to_string()
}

/// Builds a `url::Url` compatible with `tauri::webview::WebviewBuilder::proxy_url`.
/// WebView2 supports `http://host:port` and `socks5://host:port` at the environment level.
pub fn build_webview_proxy_url(profile: &ProxyProfile) -> Result<Url, String> {
    let host = hardening::validate_proxy_host(&profile.host)?;
    let scheme = match profile.scheme.to_lowercase().as_str() {
        "http" | "https" => "http",
        "socks5" => "socks5",
        other => return Err(format!("Неподдерживаемый протокол прокси: {}", other)),
    };
    let raw = format!("{}://{}:{}", scheme, host, profile.port);
    Url::parse(&raw).map_err(|e| format!("Некорректный адрес прокси ({}): {}", raw, e))
}

/// Returns an isolated WebView2 user-data directory for a given proxy profile ID so WebView2
/// can spin up a fresh `ICoreWebView2Environment` with its own `--proxy-server` flag
/// without conflicting with the main chrome WebView2 environment.
pub fn proxy_profile_data_dir(app_data_dir: &Path, profile_id: i64) -> PathBuf {
    app_data_dir
        .join("proxy_envs")
        .join(format!("profile-{}", profile_id))
}

/// Tests connectivity, external exit IP and geo through the configured HTTP/HTTPS/SOCKS5 proxy
/// (or direct connection when `profile` is `None`).
pub async fn test_proxy(profile: Option<&ProxyProfile>) -> ProxyTestResult {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("KuroBrowser/1.0");

    if let Some(p) = profile {
        let host = match hardening::validate_proxy_host(&p.host) {
            Ok(h) => h,
            Err(e) => {
                return ProxyTestResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: String::new(),
                    country: String::new(),
                    message: e,
                };
            }
        };
        let scheme = match p.scheme.to_lowercase().as_str() {
            "https" => "http",
            "socks5" => "socks5",
            _ => "http",
        };
        let proxy_url = if !p.username.trim().is_empty() {
            let user_enc: String =
                url::form_urlencoded::byte_serialize(p.username.as_bytes()).collect();
            let pass_enc: String =
                url::form_urlencoded::byte_serialize(p.password.as_bytes()).collect();
            format!("{}://{}:{}@{}:{}", scheme, user_enc, pass_enc, host, p.port)
        } else {
            format!("{}://{}:{}", scheme, host, p.port)
        };

        match reqwest::Proxy::all(&proxy_url) {
            Ok(pr) => {
                builder = builder.proxy(pr);
            }
            Err(e) => {
                return ProxyTestResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: String::new(),
                    country: String::new(),
                    message: format!("Ошибка адреса прокси: {}", e),
                };
            }
        }
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return ProxyTestResult {
                ok: false,
                latency_ms: 0,
                exit_ip: String::new(),
                country: String::new(),
                message: format!("Ошибка HTTP-клиента: {}", e),
            };
        }
    };

    let started = Instant::now();
    // Try ipwho.is first for IP + Country, fall back to api.ipify.org
    if let Ok(resp) = client.get("https://ipwho.is/").send().await {
        if resp.status().is_success() {
            let latency_ms = started.elapsed().as_millis() as u64;
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                if let Some(ip) = v["ip"].as_str() {
                    let cc = v["country_code"].as_str().unwrap_or("");
                    let country = country_name_ru(cc);
                    let city = v["city"].as_str().unwrap_or("");
                    let loc = if !city.is_empty() {
                        format!("{}, {}", country, city)
                    } else {
                        country.clone()
                    };
                    return ProxyTestResult {
                        ok: true,
                        latency_ms,
                        exit_ip: ip.to_string(),
                        country: loc.clone(),
                        message: format!("IP: {} · {} ({} мс)", ip, loc, latency_ms),
                    };
                }
            }
        }
    }

    match client.get("https://api.ipify.org?format=json").send().await {
        Ok(resp) if resp.status().is_success() => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let ip = resp
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|v| v["ip"].as_str().map(String::from))
                .unwrap_or_else(|| "unknown".into());
            ProxyTestResult {
                ok: true,
                latency_ms,
                exit_ip: ip.clone(),
                country: String::new(),
                message: format!("Соединение успешно · IP: {} ({} мс)", ip, latency_ms),
            }
        }
        Ok(resp) => ProxyTestResult {
            ok: false,
            latency_ms: started.elapsed().as_millis() as u64,
            exit_ip: String::new(),
            country: String::new(),
            message: format!("Узел вернул HTTP {}", resp.status().as_u16()),
        },
        Err(e) => ProxyTestResult {
            ok: false,
            latency_ms: started.elapsed().as_millis() as u64,
            exit_ip: String::new(),
            country: String::new(),
            message: format!("Не удалось подключиться: {}", e),
        },
    }
}

/* ---------- Live Free Proxy & Free VPN Discovery (Manual-Only, Live TCP Probed) ---------- */

#[derive(Clone)]
struct RawCandidate {
    host: String,
    port: u16,
    scheme: String,
    country_code: String,
    anonymity: String,
    source: String,
}

async fn probe_tcp_latency(host: String, port: u16, timeout_ms: u64) -> Option<u64> {
    let addr = format!("{}:{}", host, port);
    let started = Instant::now();
    match tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr)).await {
        Ok(Ok(_stream)) => Some(started.elapsed().as_millis().max(1) as u64),
        _ => None,
    }
}

async fn fetch_geonode_candidates(
    client: &reqwest::Client,
    protocols: &str,
    elite_only: bool,
    limit: usize,
) -> Vec<RawCandidate> {
    let mut url = format!(
        "https://proxylist.geonode.com/api/proxy-list?limit={}&page=1&sort_by=lastChecked&sort_type=desc&protocols={}",
        limit, protocols
    );
    if elite_only {
        url.push_str("&anonymityLevel=elite");
    }
    let Ok(resp) = client.get(&url).send().await else {
        return vec![];
    };
    if !resp.status().is_success() {
        return vec![];
    }
    let Ok(val) = resp.json::<serde_json::Value>().await else {
        return vec![];
    };
    let Some(arr) = val["data"].as_array() else {
        return vec![];
    };

    let mut out = Vec::new();
    for item in arr {
        let ip = item["ip"].as_str().unwrap_or("").trim();
        let port = item["port"]
            .as_str()
            .and_then(|s| s.parse::<u16>().ok())
            .or_else(|| item["port"].as_u64().map(|n| n as u16))
            .unwrap_or(0);
        if ip.is_empty() || port == 0 || hardening::validate_proxy_host(ip).is_err() {
            continue;
        }
        let protos = item["protocols"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.to_lowercase())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let scheme = if protos.iter().any(|p| p == "socks5") {
            "socks5"
        } else if protos.iter().any(|p| p == "https") {
            "https"
        } else if protos.iter().any(|p| p == "http") {
            "http"
        } else {
            continue;
        };
        let cc = item["country"].as_str().unwrap_or("").to_uppercase();
        let anon = item["anonymityLevel"]
            .as_str()
            .unwrap_or("anonymous")
            .to_string();
        out.push(RawCandidate {
            host: ip.to_string(),
            port,
            scheme: scheme.to_string(),
            country_code: cc,
            anonymity: anon,
            source: "GeoNode".into(),
        });
    }
    out
}

async fn fetch_proxyscrape_candidates(
    client: &reqwest::Client,
    protocol: &str,
    elite_ssl: bool,
    max_take: usize,
) -> Vec<RawCandidate> {
    let url = if elite_ssl {
        format!(
            "https://api.proxyscrape.com/v2/?request=displayproxies&protocol={}&timeout=3000&country=all&ssl=yes&anonymity=elite",
            protocol
        )
    } else {
        format!(
            "https://api.proxyscrape.com/v2/?request=displayproxies&protocol={}&timeout=3000&country=all",
            protocol
        )
    };
    let Ok(resp) = client.get(&url).send().await else {
        return vec![];
    };
    if !resp.status().is_success() {
        return vec![];
    }
    let Ok(text) = resp.text().await else {
        return vec![];
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some((host, port_s)) = trimmed.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_s.parse::<u16>() else {
            continue;
        };
        if port == 0 || hardening::validate_proxy_host(host).is_err() {
            continue;
        }
        out.push(RawCandidate {
            host: host.to_string(),
            port,
            scheme: protocol.to_string(),
            country_code: String::new(),
            anonymity: if elite_ssl { "elite" } else { "standard" }.into(),
            source: "ProxyScrape".into(),
        });
        if out.len() >= max_take {
            break;
        }
    }
    out
}

async fn probe_and_rank_nodes(
    candidates: Vec<RawCandidate>,
    kind: &str,
    max_probe: usize,
    max_return: usize,
    timeout_ms: u64,
) -> Vec<FreeNetworkNode> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for c in candidates {
        let key = format!("{}:{}:{}", c.scheme, c.host, c.port);
        if seen.insert(key) {
            unique.push(c);
            if unique.len() >= max_probe {
                break;
            }
        }
    }

    let mut handles = Vec::with_capacity(unique.len());
    for c in unique {
        handles.push(tokio::spawn(async move {
            let lat = probe_tcp_latency(c.host.clone(), c.port, timeout_ms).await?;
            Some((c, lat))
        }));
    }

    let mut verified = Vec::new();
    for h in handles {
        if let Ok(Some((c, lat))) = h.await {
            let cc = if c.country_code.is_empty() {
                "GL".to_string()
            } else {
                c.country_code.clone()
            };
            let cname = country_name_ru(&cc);
            let label_prefix = if kind == "vpn" { "Free VPN" } else { "Free Proxy" };
            verified.push(FreeNetworkNode {
                id: format!("{}-{}-{}-{}", kind, c.scheme, c.host, c.port),
                name: format!("{} · {} ({})", label_prefix, cname, c.scheme.to_uppercase()),
                kind: kind.to_string(),
                scheme: c.scheme,
                host: c.host,
                port: c.port,
                country_code: cc,
                country_name: cname,
                anonymity: c.anonymity,
                latency_ms: lat,
                source: c.source,
            });
        }
    }

    verified.sort_by_key(|n| n.latency_ms);
    verified.truncate(max_return);
    verified
}

/// Fetches live verified free HTTP/SOCKS5 proxies on user demand. NEVER auto-activates!
pub async fn fetch_free_proxies() -> Result<Vec<FreeNetworkNode>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(9))
        .user_agent("KuroBrowser/1.0")
        .build()
        .map_err(|e| e.to_string())?;

    let (geo, ps_socks, ps_http) = tokio::join!(
        fetch_geonode_candidates(&client, "socks5,http", false, 30),
        fetch_proxyscrape_candidates(&client, "socks5", false, 18),
        fetch_proxyscrape_candidates(&client, "http", false, 16),
    );

    let mut all = Vec::new();
    all.extend(geo);
    all.extend(ps_socks);
    all.extend(ps_http);

    let ranked = probe_and_rank_nodes(all, "proxy", 48, 16, 1700).await;
    if ranked.is_empty() {
        return Err("Не удалось найти живые бесплатные прокси прямо сейчас. Повторите через пару секунд.".into());
    }
    Ok(ranked)
}

async fn fetch_vpngate_servers(client: &reqwest::Client) -> Vec<VpnGateServer> {
    let Ok(resp) = client
        .get("https://www.vpngate.net/api/iphone/")
        .send()
        .await
    else {
        return vec![];
    };
    if !resp.status().is_success() {
        return vec![];
    }
    let Ok(body) = resp.text().await else {
        return vec![];
    };

    let mut servers = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('*') || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').collect();
        if cols.len() < 15 {
            continue;
        }
        let hostname = cols[0].trim();
        let ip = cols[1].trim();
        let ping_ms = cols[3].trim().parse::<u64>().unwrap_or(9999);
        let speed_bps = cols[4].trim().parse::<u64>().unwrap_or(0);
        let country_long = cols[5].trim();
        let country_short = cols[6].trim().to_uppercase();
        let sessions = cols[7].trim().parse::<u64>().unwrap_or(0);
        let ovpn_b64 = cols[14].trim();

        if ip.is_empty()
            || ovpn_b64.len() < 80
            || hardening::validate_proxy_host(ip).is_err()
            || ping_ms > 280
        {
            continue;
        }
        let speed_mbps = (speed_bps as f64) / 1_000_000.0;
        if speed_mbps < 5.0 {
            continue;
        }

        servers.push(VpnGateServer {
            hostname: hostname.to_string(),
            ip: ip.to_string(),
            country_long: country_name_ru(&country_short),
            country_short: if country_short.is_empty() {
                country_long.to_string()
            } else {
                country_short
            },
            ping_ms,
            speed_mbps: (speed_mbps * 10.0).round() / 10.0,
            sessions,
            openvpn_b64: ovpn_b64.to_string(),
        });
    }

    // Prefer fast Mbps and low ping
    servers.sort_by(|a, b| {
        b.speed_mbps
            .partial_cmp(&a.speed_mbps)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.ping_ms.cmp(&b.ping_ms))
    });
    servers.truncate(12);
    servers
}

/// Fetches live verified Free VPN browser relays (Elite SOCKS5 / HTTPS) + official VPNGate OpenVPN nodes.
/// NEVER auto-activates on fetch or startup!
pub async fn fetch_free_vpn_directory() -> Result<FreeVpnDirectory, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("KuroBrowser/1.0")
        .build()
        .map_err(|e| e.to_string())?;

    let (geo_elite, ps_elite_https, ps_socks5, vpngate) = tokio::join!(
        fetch_geonode_candidates(&client, "socks5,https", true, 32),
        fetch_proxyscrape_candidates(&client, "http", true, 16),
        fetch_proxyscrape_candidates(&client, "socks5", false, 18),
        fetch_vpngate_servers(&client),
    );

    let mut relay_candidates = Vec::new();
    relay_candidates.extend(geo_elite);
    relay_candidates.extend(ps_elite_https);
    relay_candidates.extend(ps_socks5);

    let browser_nodes = probe_and_rank_nodes(relay_candidates, "vpn", 48, 14, 1800).await;
    if browser_nodes.is_empty() && vpngate.is_empty() {
        return Err("Не удалось получить список бесплатных VPN-серверов. Проверьте интернет.".into());
    }

    let fetched_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    Ok(FreeVpnDirectory {
        browser_nodes,
        vpngate_servers: vpngate,
        fetched_at,
    })
}

/// Strips dangerous executable OpenVPN directives (`script-security`, `up`, `down`, `plugin`, etc.)
/// to prevent arbitrary command execution when importing community `.ovpn` files.
pub fn sanitize_ovpn_config(raw: &str) -> String {
    const DANGEROUS_DIRECTIVES: &[&str] = &[
        "script-security",
        "up",
        "down",
        "plugin",
        "tls-verify",
        "route-up",
        "route-pre-down",
        "ipchange",
        "learn-address",
        "auth-user-pass-verify",
        "client-connect",
        "client-disconnect",
        "management",
        "setenv",
        "ifconfig-up",
    ];
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let trimmed = line.trim();
        let first_tok = trimmed
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if DANGEROUS_DIRECTIVES.contains(&first_tok.as_str()) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Safely decodes, sanitizes, and saves a validated VPNGate `.ovpn` profile into the user's Downloads folder.
pub fn save_vpngate_ovpn(
    country_short: &str,
    ip: &str,
    openvpn_b64: &str,
) -> Result<String, String> {
    let safe_ip = hardening::validate_proxy_host(ip)?;
    let safe_cc: String = country_short
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(6)
        .collect();
    if openvpn_b64.len() > 200_000 {
        return Err("Размер конфигурации VPN превышает допустимый лимит".into());
    }
    let decoded = STANDARD
        .decode(openvpn_b64.trim())
        .map_err(|_| "Некорректная Base64-конфигурация OpenVPN".to_string())?;
    let text = String::from_utf8(decoded)
        .map_err(|_| "Конфигурация OpenVPN содержит некорректные символы".to_string())?;
    if !text.contains("client") || !text.contains("remote ") {
        return Err("Проверка безопасности: файл не похож на валидный OpenVPN-профиль".into());
    }
    let clean_text = sanitize_ovpn_config(&text);

    let home = std::env::var("USERPROFILE").map_err(|_| "Не найден каталог профиля Windows")?;
    let dl_dir = PathBuf::from(home).join("Downloads");
    let _ = std::fs::create_dir_all(&dl_dir);
    let fname = format!(
        "Kuro-VPN-{}-{}.ovpn",
        if safe_cc.is_empty() { "GLOBAL" } else { &safe_cc },
        safe_ip.replace('.', "-")
    );
    let dest = dl_dir.join(fname);
    std::fs::write(&dest, clean_text.as_bytes())
        .map_err(|e| format!("Ошибка записи .ovpn: {}", e))?;
    Ok(dest.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_http_and_socks5_urls() {
        let http_p = ProxyProfile {
            id: 1,
            name: "Local HTTP".into(),
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: 8080,
            username: String::new(),
            password: String::new(),
            bypass_list: "localhost".into(),
            active: true,
        };
        assert_eq!(
            build_webview_proxy_url(&http_p).unwrap().as_str(),
            "http://127.0.0.1:8080/"
        );

        let socks_p = ProxyProfile {
            scheme: "socks5".into(),
            port: 1080,
            ..http_p
        };
        assert_eq!(
            build_webview_proxy_url(&socks_p).unwrap().as_str(),
            "socks5://127.0.0.1:1080"
        );

        let dirty_ovpn = "client\nremote 1.2.3.4 1194\nscript-security 2\nup /bin/sh -c evil\nplugin evil.so\nproto udp\n";
        let clean = sanitize_ovpn_config(dirty_ovpn);
        assert!(clean.contains("client"));
        assert!(clean.contains("remote 1.2.3.4 1194"));
        assert!(clean.contains("proto udp"));
        assert!(!clean.contains("script-security"));
        assert!(!clean.contains("up /bin/sh"));
        assert!(!clean.contains("plugin"));
    }
}
