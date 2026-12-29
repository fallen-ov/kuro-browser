use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use url::Url;

#[derive(Serialize, Clone)]
pub struct UrlRisk {
    pub safe: bool,
    pub level: String,
    pub reason: String,
    pub should_vt_scan: bool,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct VtReport {
    pub target: String,
    pub target_kind: String, // "url" | "file"
    pub status: String,      // "clean" | "suspicious" | "danger" | "unknown" | "no_key" | "rate_limited" | "error"
    pub malicious: u32,
    pub suspicious: u32,
    pub harmless: u32,
    pub undetected: u32,
    pub total: u32,
    pub threat_label: String,
    pub flagged_engines: Vec<String>,
    pub summary: String,
    pub ai_explanation: String,
    pub vt_link: String,
    pub sha256: String,
    pub cached: bool,
}

#[derive(Serialize, Clone)]
pub struct VtQuotaStatus {
    pub remaining_minute: usize,
    pub remaining_day: usize,
    pub limit_minute: usize,
    pub limit_day: usize,
}

#[derive(Clone, Default)]
pub struct AiConfig {
    pub provider: String, // "gemini" | "openai"
    pub api_key: String,
    pub model: String,
    pub base_url: String,
}

const VT_LIMIT_PER_MIN: usize = 4;
const VT_LIMIT_PER_DAY: usize = 500;

const SUSPICIOUS_EXTS: &[&str] = &[
    ".exe", ".scr", ".bat", ".cmd", ".msi", ".vbs", ".ps1", ".hta", ".lnk", ".jar", ".dll", ".iso",
    ".img", ".com", ".pif",
];

const PHISHING_PATTERNS: &[&str] = &[
    "steamcommunlty",
    "steancommunity",
    "dlscord",
    "disc0rd",
    "paypal-secure",
    "paypal-verify",
    "google-verify",
    "apple-id-verify",
    "metamask-restore",
    "free-nitro",
    "discord-gift",
    "wallet-connect-verify",
    "sberbank-online-",
    "tinkoff-verify",
];

const SHORTENERS: &[&str] = &[
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "clck.ru",
];

pub struct SecurityEngine {
    client: reqwest::Client,
    minute_hits: Mutex<VecDeque<Instant>>,
    day_hits: Mutex<VecDeque<Instant>>,
    cache: Mutex<HashMap<String, (Instant, VtReport)>>,
}

impl SecurityEngine {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("KuroBrowser/0.3")
            .build()
            .expect("reqwest client build");
        Self {
            client,
            minute_hits: Mutex::new(VecDeque::new()),
            day_hits: Mutex::new(VecDeque::new()),
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn quota_status(&self) -> VtQuotaStatus {
        let now = Instant::now();
        let min_used = self
            .minute_hits
            .lock()
            .map(|mut q| {
                while q.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60)) {
                    q.pop_front();
                }
                q.len()
            })
            .unwrap_or(0);
        let day_used = self
            .day_hits
            .lock()
            .map(|mut q| {
                while q.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(86400))
                {
                    q.pop_front();
                }
                q.len()
            })
            .unwrap_or(0);

        VtQuotaStatus {
            remaining_minute: VT_LIMIT_PER_MIN.saturating_sub(min_used),
            remaining_day: VT_LIMIT_PER_DAY.saturating_sub(day_used),
            limit_minute: VT_LIMIT_PER_MIN,
            limit_day: VT_LIMIT_PER_DAY,
        }
    }

    fn try_consume_quota(&self) -> Result<(), String> {
        let now = Instant::now();
        let mut mq = self.minute_hits.lock().map_err(|_| "quota lock")?;
        while mq.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60)) {
            mq.pop_front();
        }
        if mq.len() >= VT_LIMIT_PER_MIN {
            return Err("Достигнут лимит VirusTotal Free API (4 запроса/мин). Подождите минуту.".into());
        }

        let mut dq = self.day_hits.lock().map_err(|_| "quota lock")?;
        while dq.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(86400)) {
            dq.pop_front();
        }
        if dq.len() >= VT_LIMIT_PER_DAY {
            return Err("Исчерпан дневной лимит VirusTotal Free API (500 запросов/день).".into());
        }

        mq.push_back(now);
        dq.push_back(now);
        Ok(())
    }

    fn get_cached(&self, key: &str) -> Option<VtReport> {
        let mut guard = self.cache.lock().ok()?;
        if let Some((ts, rep)) = guard.get(key) {
            if Instant::now().duration_since(*ts) < Duration::from_secs(1800) {
                let mut cloned = rep.clone();
                cloned.cached = true;
                return Some(cloned);
            }
            guard.remove(key);
        }
        None
    }

    fn put_cached(&self, key: String, rep: &VtReport) {
        if let Ok(mut guard) = self.cache.lock() {
            let now = Instant::now();
            if guard.len() > 256 {
                guard.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(1800));
                if guard.len() > 256 {
                    guard.clear();
                }
            }
            guard.insert(key, (now, rep.clone()));
        }
    }

    pub async fn scan_url(
        &self,
        raw_url: &str,
        vt_api_key: &str,
        ai_cfg: &AiConfig,
        submit_if_missing: bool,
    ) -> VtReport {
        let url_clean = raw_url.trim().to_string();
        let cache_key = format!("url:{}", url_clean);
        if let Some(cached) = self.get_cached(&cache_key) {
            return cached;
        }

        let url_id = URL_SAFE_NO_PAD.encode(url_clean.as_bytes());
        let vt_link = format!("https://www.virustotal.com/gui/url/{}", url_id);

        if vt_api_key.trim().is_empty() {
            return VtReport {
                target: url_clean,
                target_kind: "url".into(),
                status: "no_key".into(),
                malicious: 0,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                total: 0,
                threat_label: String::new(),
                flagged_engines: vec![],
                summary: "Добавьте ключ VirusTotal API v3 в панели «Защита» для облачной проверки."
                    .into(),
                ai_explanation: String::new(),
                vt_link,
                sha256: String::new(),
                cached: false,
            };
        }

        if let Err(msg) = self.try_consume_quota() {
            return VtReport {
                target: url_clean,
                target_kind: "url".into(),
                status: "rate_limited".into(),
                malicious: 0,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                total: 0,
                threat_label: String::new(),
                flagged_engines: vec![],
                summary: msg,
                ai_explanation: String::new(),
                vt_link,
                sha256: String::new(),
                cached: false,
            };
        }

        let endpoint = format!("https://www.virustotal.com/api/v3/urls/{}", url_id);
        let resp = match self
            .client
            .get(&endpoint)
            .header("x-apikey", vt_api_key.trim())
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return error_report(url_clean, "url", vt_link, String::new(), e.to_string()),
        };

        if resp.status().as_u16() == 404 {
            if submit_if_missing && self.try_consume_quota().is_ok() {
                let sub = self
                    .client
                    .post("https://www.virustotal.com/api/v3/urls")
                    .header("x-apikey", vt_api_key.trim())
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(format!(
                        "url={}",
                        url::form_urlencoded::byte_serialize(url_clean.as_bytes()).collect::<String>()
                    ))
                    .send()
                    .await;
                if let Ok(sr) = sub {
                    if sr.status().is_success() {
                        return VtReport {
                            target: url_clean,
                            target_kind: "url".into(),
                            status: "unknown".into(),
                            malicious: 0,
                            suspicious: 0,
                            harmless: 0,
                            undetected: 0,
                            total: 0,
                            threat_label: String::new(),
                            flagged_engines: vec![],
                            summary: "URL отправлен на первичный анализ в VirusTotal. Повторите проверку через 10–15 сек."
                                .into(),
                            ai_explanation: String::new(),
                            vt_link,
                            sha256: String::new(),
                            cached: false,
                        };
                    }
                }
            }
            return VtReport {
                target: url_clean,
                target_kind: "url".into(),
                status: "unknown".into(),
                malicious: 0,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                total: 0,
                threat_label: String::new(),
                flagged_engines: vec![],
                summary: "URL ещё не встречался в базе VirusTotal.".into(),
                ai_explanation: String::new(),
                vt_link,
                sha256: String::new(),
                cached: false,
            };
        }

        if !resp.status().is_success() {
            let code = resp.status().as_u16();
            let msg = if code == 401 {
                "Неверный ключ VirusTotal API v3 (HTTP 401).".to_string()
            } else if code == 429 {
                "VirusTotal вернул HTTP 429 (превышена квота API).".to_string()
            } else {
                format!("Ошибка VirusTotal API (HTTP {}).", code)
            };
            return error_report(url_clean, "url", vt_link, String::new(), msg);
        }

        let json: serde_json::Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => return error_report(url_clean, "url", vt_link, String::new(), e.to_string()),
        };

        let mut report = parse_vt_attributes(&json, url_clean, "url", vt_link, String::new());
        if report.malicious > 0 || report.suspicious > 0 {
            report.ai_explanation = self.explain_threat(&report, ai_cfg).await;
        }
        self.put_cached(cache_key, &report);
        report
    }

    pub async fn scan_file_hash(
        &self,
        filename: &str,
        sha256: &str,
        vt_api_key: &str,
        ai_cfg: &AiConfig,
    ) -> VtReport {
        let hash_lower = sha256.trim().to_lowercase();
        let cache_key = format!("file:{}", hash_lower);
        if let Some(mut cached) = self.get_cached(&cache_key) {
            cached.target = filename.to_string();
            return cached;
        }

        let vt_link = format!("https://www.virustotal.com/gui/file/{}", hash_lower);

        if vt_api_key.trim().is_empty() {
            return VtReport {
                target: filename.to_string(),
                target_kind: "file".into(),
                status: "no_key".into(),
                malicious: 0,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                total: 0,
                threat_label: String::new(),
                flagged_engines: vec![],
                summary: "SHA-256 вычислен. Добавьте ключ VirusTotal в «Защита» для автопроверки."
                    .into(),
                ai_explanation: String::new(),
                vt_link,
                sha256: hash_lower,
                cached: false,
            };
        }

        if let Err(msg) = self.try_consume_quota() {
            return VtReport {
                target: filename.to_string(),
                target_kind: "file".into(),
                status: "rate_limited".into(),
                malicious: 0,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                total: 0,
                threat_label: String::new(),
                flagged_engines: vec![],
                summary: msg,
                ai_explanation: String::new(),
                vt_link,
                sha256: hash_lower,
                cached: false,
            };
        }

        let endpoint = format!("https://www.virustotal.com/api/v3/files/{}", hash_lower);
        let resp = match self
            .client
            .get(&endpoint)
            .header("x-apikey", vt_api_key.trim())
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return error_report(filename.to_string(), "file", vt_link, hash_lower, e.to_string())
            }
        };

        if resp.status().as_u16() == 404 {
            let rep = VtReport {
                target: filename.to_string(),
                target_kind: "file".into(),
                status: "unknown".into(),
                malicious: 0,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                total: 0,
                threat_label: String::new(),
                flagged_engines: vec![],
                summary: "Хэш файла не найден в базе VirusTotal (новый или уникальный файл)."
                    .into(),
                ai_explanation: String::new(),
                vt_link,
                sha256: hash_lower,
                cached: false,
            };
            self.put_cached(cache_key, &rep);
            return rep;
        }

        if !resp.status().is_success() {
            let code = resp.status().as_u16();
            let msg = if code == 401 {
                "Неверный ключ VirusTotal API v3 (HTTP 401).".to_string()
            } else if code == 429 {
                "VirusTotal вернул HTTP 429 (превышена квота API).".to_string()
            } else {
                format!("Ошибка VirusTotal API (HTTP {}).", code)
            };
            return error_report(filename.to_string(), "file", vt_link, hash_lower, msg);
        }

        let json: serde_json::Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                return error_report(filename.to_string(), "file", vt_link, hash_lower, e.to_string())
            }
        };

        let mut report =
            parse_vt_attributes(&json, filename.to_string(), "file", vt_link, hash_lower);
        if report.malicious > 0 || report.suspicious > 0 {
            report.ai_explanation = self.explain_threat(&report, ai_cfg).await;
        }
        self.put_cached(cache_key, &report);
        report
    }

    pub async fn explain_threat(&self, report: &VtReport, ai_cfg: &AiConfig) -> String {
        if !ai_cfg.api_key.trim().is_empty() {
            if let Ok(text) = self.query_ai_explainer(report, ai_cfg).await {
                if !text.trim().is_empty() {
                    return text.trim().to_string();
                }
            }
        }
        local_russian_threat_explanation(report)
    }

    async fn query_ai_explainer(&self, report: &VtReport, cfg: &AiConfig) -> Result<String, String> {
        let prompt = format!(
            "Ты встроенный модуль безопасности браузера Kuro. Кратко (3–4 предложения на русском, без воды и без markdown-заголовков) объясни пользователю отчёт VirusTotal:\n\
            Объект ({kind}): {target}\n\
            Детекты: malicious={mal}, suspicious={sus}, всего движков={tot}\n\
            Метка угрозы: {label}\n\
            Сработавшие движки: {engines}\n\
            Скажи: что это скорее всего (троян, стилер, фишинг, рекламное ПО или вероятное ложное срабатывание) и что делать пользователю.",
            kind = report.target_kind,
            target = report.target,
            mal = report.malicious,
            sus = report.suspicious,
            tot = report.total,
            label = if report.threat_label.is_empty() { "нет" } else { &report.threat_label },
            engines = if report.flagged_engines.is_empty() {
                "нет".to_string()
            } else {
                report.flagged_engines.join(", ")
            }
        );

        let provider = cfg.provider.to_lowercase();
        if provider == "openai" || !cfg.base_url.trim().is_empty() {
            let base = if cfg.base_url.trim().is_empty() {
                "https://api.openai.com/v1"
            } else {
                cfg.base_url.trim().trim_end_matches('/')
            };
            let model = if cfg.model.trim().is_empty() {
                "gpt-4o-mini"
            } else {
                cfg.model.trim()
            };
            let body = serde_json::json!({
                "model": model,
                "messages": [
                    { "role": "system", "content": "Отвечай кратко, по делу, на русском языке." },
                    { "role": "user", "content": prompt }
                ],
                "temperature": 0.2,
                "max_tokens": 260
            });
            let resp = self
                .client
                .post(format!("{}/chat/completions", base))
                .header("Authorization", format!("Bearer {}", cfg.api_key.trim()))
                .json(&body)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("AI HTTP {}", resp.status()));
            }
            let val: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
            let text = val["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or("")
                .to_string();
            Ok(text)
        } else {
            let raw_model = if cfg.model.trim().is_empty() {
                "gemini-2.5-flash"
            } else {
                cfg.model.trim()
            };
            let model = if raw_model.len() <= 80
                && raw_model
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                raw_model
            } else {
                "gemini-2.5-flash"
            };
            let endpoint = format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                model
            );
            let body = serde_json::json!({
                "contents": [{ "parts": [{ "text": prompt }] }],
                "generationConfig": { "temperature": 0.2, "maxOutputTokens": 260 }
            });
            let resp = self
                .client
                .post(endpoint)
                .header("x-goog-api-key", cfg.api_key.trim())
                .json(&body)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("Gemini HTTP {}", resp.status()));
            }
            let val: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
            let text = val["candidates"][0]["content"]["parts"][0]["text"]
                .as_str()
                .unwrap_or("")
                .to_string();
            Ok(text)
        }
    }
}

fn error_report(
    target: String,
    kind: &str,
    vt_link: String,
    sha256: String,
    err: String,
) -> VtReport {
    VtReport {
        target,
        target_kind: kind.into(),
        status: "error".into(),
        malicious: 0,
        suspicious: 0,
        harmless: 0,
        undetected: 0,
        total: 0,
        threat_label: String::new(),
        flagged_engines: vec![],
        summary: err,
        ai_explanation: String::new(),
        vt_link,
        sha256,
        cached: false,
    }
}

fn parse_vt_attributes(
    json: &serde_json::Value,
    target: String,
    kind: &str,
    vt_link: String,
    sha256: String,
) -> VtReport {
    let attrs = &json["data"]["attributes"];
    let stats = &attrs["last_analysis_stats"];
    let malicious = stats["malicious"].as_u64().unwrap_or(0) as u32;
    let suspicious = stats["suspicious"].as_u64().unwrap_or(0) as u32;
    let harmless = stats["harmless"].as_u64().unwrap_or(0) as u32;
    let undetected = stats["undetected"].as_u64().unwrap_or(0) as u32;
    let total = malicious + suspicious + harmless + undetected;

    let threat_label = attrs["popular_threat_classification"]["suggested_threat_label"]
        .as_str()
        .unwrap_or("")
        .to_string();

    let mut flagged = Vec::new();
    if let Some(results) = attrs["last_analysis_results"].as_object() {
        for (engine, entry) in results {
            let cat = entry["category"].as_str().unwrap_or("");
            if cat == "malicious" || cat == "suspicious" {
                let res = entry["result"].as_str().unwrap_or(cat);
                flagged.push(format!("{}: {}", engine, res));
            }
        }
    }
    flagged.sort();
    flagged.truncate(8);

    let (status, summary) = if malicious > 0 {
        (
            "danger".to_string(),
            format!(
                "Возможная угроза: {}/{} движков ({} вредонос., {} подозр.){} · файл сохранён",
                malicious + suspicious,
                total,
                malicious,
                suspicious,
                if threat_label.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", threat_label)
                }
            ),
        )
    } else if suspicious > 0 {
        (
            "suspicious".to_string(),
            format!(
                "Возможная угроза: {} из {} движков отметили риск · файл сохранён",
                suspicious, total
            ),
        )
    } else {
        (
            "clean".to_string(),
            format!("Чисто по базе VirusTotal (0/{} угроз).", total),
        )
    };

    VtReport {
        target,
        target_kind: kind.into(),
        status,
        malicious,
        suspicious,
        harmless,
        undetected,
        total,
        threat_label,
        flagged_engines: flagged,
        summary,
        ai_explanation: String::new(),
        vt_link,
        sha256,
        cached: false,
    }
}

pub fn local_russian_threat_explanation(report: &VtReport) -> String {
    let joined = format!(
        "{} {}",
        report.threat_label.to_lowercase(),
        report.flagged_engines.join(" ").to_lowercase()
    );

    if report.malicious == 0 && report.suspicious == 0 {
        return "Антивирусные движки VirusTotal не нашли угроз.".into();
    }

    let threat_type = if joined.contains("stealer")
        || joined.contains("infostealer")
        || joined.contains("redline")
        || joined.contains("lumma")
        || joined.contains("raccoon")
        || joined.contains("vidar")
    {
        "высокий риск стилера (кража паролей, cookies браузера и криптокошельков)"
    } else if joined.contains("ransom") || joined.contains("crypt") && joined.contains("lock") {
        "похоже на вымогатель (ransomware), шифрующий файлы на диске"
    } else if joined.contains("rat")
        || joined.contains("backdoor")
        || joined.contains("remcos")
        || joined.contains("asyncrat")
    {
        "похоже на троян удалённого доступа (RAT / бэкдор)"
    } else if joined.contains("trojan") || joined.contains("downloader") || joined.contains("dropper")
    {
        "детектируется как троян или загрузчик вредоносного ПО"
    } else if joined.contains("phish") || joined.contains("scam") {
        "фишинговый ресурс для перехвата логинов, паролей или платёжных данных"
    } else if joined.contains("pup")
        || joined.contains("pua")
        || joined.contains("adware")
        || joined.contains("bundler")
        || joined.contains("hacktool")
        || joined.contains("crack")
    {
        "потенциально нежелательное ПО (PUP / рекламный установщик / кряк)"
    } else if report.malicious <= 2 && report.total >= 40 {
        "единичное срабатывание (часто бывает ложным на новых неподписанных сборках, но запускайте только если точно доверяете источнику)"
    } else {
        "подтверждённая вредоносная активность сразу по нескольким антивирусным движкам"
    };

    let advice = if report.malicious >= 3 {
        "Файл не удалён автоматически — запускайте только если точно доверяете источнику, иначе лучше удалить его вручную."
    } else if report.malicious >= 1 {
        "Возможная угроза: файл сохранён на диске — проверьте источник перед запуском."
    } else {
        "Возможная угроза: файл сохранён — проявите осторожность и сверьте источник."
    };

    format!(
        "Разбор Kuro Guard: {} (детекты: {}/{}). {}",
        threat_type,
        report.malicious + report.suspicious,
        report.total,
        advice
    )
}

pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    Ok(hex)
}

pub fn quick_check_url(raw_url: &str) -> UrlRisk {
    let trimmed = raw_url.trim();
    let lower = trimmed.to_lowercase();

    if lower.is_empty() || lower.starts_with("kuro://") {
        return UrlRisk {
            safe: true,
            level: "ok".into(),
            reason: "Системная страница Kuro".into(),
            should_vt_scan: false,
        };
    }

    if lower.contains("xn--") {
        return UrlRisk {
            safe: false,
            level: "warn".into(),
            reason: "Обнаружен Punycode (возможна подмена домена)".into(),
            should_vt_scan: true,
        };
    }

    if PHISHING_PATTERNS.iter().any(|p| lower.contains(p)) {
        return UrlRisk {
            safe: false,
            level: "high".into(),
            reason: "Домен похож на фишинговую подмену популярного сервиса".into(),
            should_vt_scan: true,
        };
    }

    let path_without_query = lower.split('?').next().unwrap_or(&lower);
    if SUSPICIOUS_EXTS
        .iter()
        .any(|ext| path_without_query.ends_with(ext))
    {
        return UrlRisk {
            safe: false,
            level: "high".into(),
            reason: "Прямая ссылка на исполняемый файл — проверяем через VirusTotal".into(),
            should_vt_scan: true,
        };
    }

    if let Ok(parsed) = Url::parse(trimmed) {
        if !parsed.username().is_empty() {
            return UrlRisk {
                safe: false,
                level: "high".into(),
                reason: "URL содержит логин перед @ (частый приём фишинга)".into(),
                should_vt_scan: true,
            };
        }
        if let Some(host) = parsed.host_str() {
            let host_lower = host.to_lowercase();
            let is_ip = host_lower.parse::<std::net::IpAddr>().is_ok();
            let is_local = host_lower == "127.0.0.1"
                || host_lower == "::1"
                || host_lower == "localhost"
                || host_lower.starts_with("192.168.")
                || host_lower.starts_with("10.");
            if is_ip && !is_local {
                return UrlRisk {
                    safe: false,
                    level: "warn".into(),
                    reason: "Прямой переход по внешнему IP-адресу без домена".into(),
                    should_vt_scan: true,
                };
            }
            if SHORTENERS.iter().any(|s| host_lower == *s) {
                return UrlRisk {
                    safe: false,
                    level: "warn".into(),
                    reason: "Сокращённая ссылка — конечный адрес скрыт".into(),
                    should_vt_scan: true,
                };
            }
            if parsed.scheme() == "http" && !is_local {
                let p = parsed.path().to_lowercase();
                if p.contains("login") || p.contains("signin") || p.contains("auth") || p.contains("pay") {
                    return UrlRisk {
                        safe: false,
                        level: "warn".into(),
                        reason: "Незащищённый HTTP на странице входа/оплаты".into(),
                        should_vt_scan: true,
                    };
                }
            }
        }
    }

    UrlRisk {
        safe: true,
        level: "ok".into(),
        reason: "Локальная проверка пройдена".into(),
        should_vt_scan: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heuristics_catch_phishing_punycode_and_executables() {
        assert!(!quick_check_url("https://xn--pple-43d.com").safe);
        assert!(!quick_check_url("https://dlscord.com/nitro").safe);
        assert!(!quick_check_url("https://example.com/setup.exe?v=1").safe);
        assert!(!quick_check_url("https://google.com@evil.test/login").safe);
        assert!(quick_check_url("https://github.com/rust-lang/rust").safe);
        assert!(quick_check_url("http://127.0.0.1:8080/login").safe);
    }

    #[test]
    fn local_explainer_classifies_stealer_and_false_positive() {
        let stealer = VtReport {
            target: "cheat.exe".into(),
            target_kind: "file".into(),
            status: "danger".into(),
            malicious: 18,
            suspicious: 2,
            harmless: 0,
            undetected: 50,
            total: 70,
            threat_label: "trojan.lumma/stealer".into(),
            flagged_engines: vec!["Kaspersky: Trojan-PSW.Win32.Lumma".into()],
            summary: String::new(),
            ai_explanation: String::new(),
            vt_link: String::new(),
            sha256: "abc".into(),
            cached: false,
        };
        let exp = local_russian_threat_explanation(&stealer);
        assert!(exp.contains("стилера"));
        assert!(exp.contains("удалить"));

        let fp = VtReport {
            malicious: 1,
            suspicious: 0,
            total: 68,
            threat_label: String::new(),
            flagged_engines: vec!["MinorAV: Generic.Suspicious".into()],
            ..stealer
        };
        assert!(local_russian_threat_explanation(&fp).contains("ложным"));
    }
}
