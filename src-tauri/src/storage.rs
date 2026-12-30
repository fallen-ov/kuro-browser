use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone)]
pub struct HistoryItem {
    pub url: String,
    pub title: String,
    pub visited_at: i64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SessionTab {
    pub id: u32,
    pub url: String,
    pub title: String,
    #[serde(default)]
    pub favicon: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub group_id: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TabGroup {
    pub id: String,
    pub name: String,
    pub color: String,
    #[serde(default)]
    pub collapsed: bool,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct SavedSession {
    pub tabs: Vec<SessionTab>,
    pub active_tab_id: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct BookmarkItem {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub favicon: String,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct NoteItem {
    pub id: i64,
    pub text: String,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct DownloadItem {
    pub id: i64,
    pub url: String,
    pub filename: String,
    pub path: String,
    pub total_bytes: i64,
    pub received_bytes: i64,
    pub state: String,
    pub sha256: String,
    pub vt_status: String,
    pub vt_malicious: i64,
    pub vt_suspicious: i64,
    pub vt_total: i64,
    pub vt_summary: String,
    pub ai_explanation: String,
    pub created_at: i64,
    #[serde(default)]
    pub speed_bps: u64,
    #[serde(default = "default_eta_unknown")]
    pub eta_secs: i64,
}

fn default_eta_unknown() -> i64 {
    -1
}

#[derive(Serialize, Deserialize, Clone)]
pub struct AiMessage {
    pub id: i64,
    pub role: String, // "user" | "assistant"
    pub content: String,
    pub attached_url: String,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ProxyProfile {
    pub id: i64,
    pub name: String,
    pub scheme: String, // "direct" | "http" | "https" | "socks5"
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub bypass_list: String,
    pub active: bool,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SecurityEvent {
    pub id: i64,
    pub level: String,    // "info" | "warn" | "critical"
    pub category: String, // "admin" | "firewall" | "exploit" | "vault" | "virustotal" | "network"
    pub message: String,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct DbStats {
    pub history_count: i64,
    pub bookmarks_count: i64,
    pub notes_count: i64,
    pub downloads_count: i64,
    pub ai_messages_count: i64,
    pub proxies_count: i64,
    pub security_events_count: i64,
    pub encrypted_secrets_count: i64,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct SyncPayload {
    pub version: u32,
    pub exported_at: i64,
    pub bookmarks: Vec<BookmarkItem>,
    pub notes: Vec<NoteItem>,
    pub history: Vec<HistoryItem>,
    pub settings: HashMap<String, String>,
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn init_db(path: PathBuf) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let conn = Connection::open(path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            title TEXT NOT NULL,
            visited_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS session_tabs (
            position INTEGER PRIMARY KEY,
            tab_id INTEGER NOT NULL,
            url TEXT NOT NULL,
            title TEXT NOT NULL,
            favicon TEXT NOT NULL DEFAULT '',
            pinned INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 0,
            group_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS site_zooms (
            domain TEXT PRIMARY KEY,
            zoom REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tab_groups (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            color TEXT NOT NULL,
            collapsed INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS bookmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            favicon TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            text TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS downloads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            filename TEXT NOT NULL,
            path TEXT NOT NULL,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            received_bytes INTEGER NOT NULL DEFAULT 0,
            state TEXT NOT NULL DEFAULT 'in_progress',
            sha256 TEXT NOT NULL DEFAULT '',
            vt_status TEXT NOT NULL DEFAULT 'pending',
            vt_malicious INTEGER NOT NULL DEFAULT 0,
            vt_suspicious INTEGER NOT NULL DEFAULT 0,
            vt_total INTEGER NOT NULL DEFAULT 0,
            vt_summary TEXT NOT NULL DEFAULT '',
            ai_explanation TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ai_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            attached_url TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS proxy_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            scheme TEXT NOT NULL,
            host TEXT NOT NULL DEFAULT '',
            port INTEGER NOT NULL DEFAULT 0,
            username TEXT NOT NULL DEFAULT '',
            password TEXT NOT NULL DEFAULT '',
            bypass_list TEXT NOT NULL DEFAULT 'localhost;127.0.0.1',
            active INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            level TEXT NOT NULL,
            category TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_history_visited_at ON history(visited_at DESC);
        CREATE INDEX IF NOT EXISTS idx_history_url ON history(url);
        CREATE INDEX IF NOT EXISTS idx_downloads_created_at ON downloads(created_at DESC);",
    )
    .map_err(|e| e.to_string())?;
    migrate_schema(&conn)?;
    Ok(conn)
}

/// Safely migrates existing SQLite databases created by earlier Kuro versions.
pub fn migrate_schema(conn: &Connection) -> Result<(), String> {
    let mut has_group_id = false;
    {
        let mut stmt = conn
            .prepare("PRAGMA table_info(session_tabs)")
            .map_err(|e| e.to_string())?;
        let cols = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| e.to_string())?;
        for col in cols.flatten() {
            if col == "group_id" {
                has_group_id = true;
                break;
            }
        }
    }
    if !has_group_id {
        conn.execute(
            "ALTER TABLE session_tabs ADD COLUMN group_id TEXT NOT NULL DEFAULT ''",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS site_zooms (
            domain TEXT PRIMARY KEY,
            zoom REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tab_groups (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            color TEXT NOT NULL,
            collapsed INTEGER NOT NULL DEFAULT 0
        );",
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/* ---------- History ---------- */

pub fn add_history(conn: &Connection, url: &str, title: &str) {
    if url.is_empty() || url.starts_with("kuro://") {
        return;
    }
    let now = now_unix();
    let _ = conn.execute(
        "INSERT INTO history (url, title, visited_at) VALUES (?1, ?2, ?3)",
        params![url, title, now],
    );
    // Keep history table bounded (last 5,000 entries) so SQLite stays fast and lean
    let _ = conn.execute(
        "DELETE FROM history WHERE id NOT IN (SELECT id FROM history ORDER BY id DESC LIMIT 5000)",
        [],
    );
}

pub fn update_latest_history_title(conn: &Connection, url: &str, title: &str) {
    if url.is_empty() || title.is_empty() || url.starts_with("kuro://") {
        return;
    }
    let _ = conn.execute(
        "UPDATE history SET title = ?1 WHERE id = (
            SELECT id FROM history WHERE url = ?2 ORDER BY id DESC LIMIT 1
        )",
        params![title, url],
    );
}

pub fn recent_history(conn: &Connection, limit: usize) -> Vec<HistoryItem> {
    let mut stmt = match conn.prepare(
        "SELECT url, title, visited_at FROM history ORDER BY visited_at DESC, id DESC LIMIT ?1",
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    stmt.query_map(params![limit as i64], |row| {
        Ok(HistoryItem {
            url: row.get(0)?,
            title: row.get(1)?,
            visited_at: row.get(2)?,
        })
    })
    .map(|rows| rows.filter_map(Result::ok).collect())
    .unwrap_or_default()
}

pub fn clear_history(conn: &Connection) -> Result<(), String> {
    conn.execute("DELETE FROM history", [])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/* ---------- Session ---------- */

pub fn load_session(conn: &Connection) -> SavedSession {
    let mut stmt = match conn.prepare(
        "SELECT tab_id, url, title, favicon, pinned, is_active, group_id
         FROM session_tabs ORDER BY position ASC",
    ) {
        Ok(s) => s,
        Err(_) => return SavedSession::default(),
    };

    let mut tabs = Vec::new();
    let mut active_tab_id = None;

    if let Ok(rows) = stmt.query_map([], |row| {
        let id: u32 = row.get::<_, i64>(0)? as u32;
        let url: String = row.get(1)?;
        let title: String = row.get(2)?;
        let favicon: String = row.get(3)?;
        let pinned: bool = row.get::<_, i64>(4)? != 0;
        let is_active: bool = row.get::<_, i64>(5)? != 0;
        let group_id: String = row.get::<_, String>(6).unwrap_or_default();
        Ok((
            SessionTab {
                id,
                url,
                title,
                favicon,
                pinned,
                group_id,
            },
            is_active,
        ))
    }) {
        for item in rows.flatten() {
            if item.1 {
                active_tab_id = Some(item.0.id);
            }
            tabs.push(item.0);
        }
    }

    if active_tab_id.is_none() {
        active_tab_id = tabs.first().map(|t| t.id);
    }

    SavedSession {
        tabs,
        active_tab_id,
    }
}

pub fn save_session(
    conn: &mut Connection,
    tabs: &[SessionTab],
    active_tab_id: u32,
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM session_tabs", [])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO session_tabs (position, tab_id, url, title, favicon, pinned, is_active, group_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .map_err(|e| e.to_string())?;
        for (pos, tab) in tabs.iter().enumerate() {
            let is_active = if tab.id == active_tab_id { 1i64 } else { 0i64 };
            let pinned = if tab.pinned { 1i64 } else { 0i64 };
            stmt.execute(params![
                pos as i64,
                tab.id as i64,
                tab.url,
                tab.title,
                tab.favicon,
                pinned,
                is_active,
                tab.group_id.trim()
            ])
            .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

/* ---------- Per-Domain Zoom Memory ---------- */

pub fn extract_domain_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("kuro://") || trimmed.starts_with("about:") {
        return None;
    }
    let host = if trimmed.contains("://") {
        url::Url::parse(trimmed)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_string()))?
    } else {
        url::Url::parse(&format!("https://{}", trimmed))
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_string()))?
    };
    let clean = host.trim().trim_matches('.').to_lowercase();
    if clean.is_empty() || clean.len() > 255 {
        return None;
    }
    if clean.bytes().any(|b| b <= 0x20 || b == b'/' || b == b'\\') {
        return None;
    }
    Some(clean)
}

pub fn get_site_zooms(conn: &Connection) -> HashMap<String, f64> {
    let mut map = HashMap::new();
    let mut stmt = match conn.prepare("SELECT domain, zoom FROM site_zooms") {
        Ok(s) => s,
        Err(_) => return map,
    };
    if let Ok(rows) = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, f64>(1)?))
    }) {
        for (domain, zoom) in rows.flatten() {
            if zoom.is_finite() {
                map.insert(domain, zoom.clamp(0.5, 2.5));
            }
        }
    }
    map
}

pub fn get_site_zoom(conn: &Connection, domain_or_url: &str) -> Option<f64> {
    let domain = extract_domain_from_url(domain_or_url)?;
    conn.query_row(
        "SELECT zoom FROM site_zooms WHERE domain = ?1",
        params![domain],
        |row| row.get::<_, f64>(0),
    )
    .ok()
    .filter(|z| z.is_finite())
    .map(|z| z.clamp(0.5, 2.5))
}

pub fn set_site_zoom(
    conn: &Connection,
    domain_or_url: &str,
    zoom: f64,
) -> Result<HashMap<String, f64>, String> {
    if !zoom.is_finite() {
        return Err("Некорректное значение масштаба".into());
    }
    let domain = extract_domain_from_url(domain_or_url)
        .ok_or_else(|| "Некорректный домен для сохранения масштаба".to_string())?;
    let clamped = (zoom.clamp(0.5, 2.5) * 100.0).round() / 100.0;
    if (clamped - 1.0).abs() < 0.005 {
        conn.execute("DELETE FROM site_zooms WHERE domain = ?1", params![domain])
            .map_err(|e| e.to_string())?;
    } else {
        conn.execute(
            "INSERT INTO site_zooms (domain, zoom) VALUES (?1, ?2)
             ON CONFLICT(domain) DO UPDATE SET zoom = excluded.zoom",
            params![domain, clamped],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(get_site_zooms(conn))
}

/* ---------- Tab Groups ---------- */

pub fn get_tab_groups(conn: &Connection) -> Vec<TabGroup> {
    let mut stmt = match conn.prepare(
        "SELECT id, name, color, collapsed FROM tab_groups ORDER BY rowid ASC",
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    stmt.query_map([], |row| {
        Ok(TabGroup {
            id: row.get(0)?,
            name: row.get(1)?,
            color: row.get(2)?,
            collapsed: row.get::<_, i64>(3)? != 0,
        })
    })
    .map(|rows| rows.filter_map(Result::ok).collect())
    .unwrap_or_default()
}

pub fn save_tab_groups(
    conn: &mut Connection,
    groups: &[TabGroup],
) -> Result<Vec<TabGroup>, String> {
    if groups.len() > 100 {
        return Err("Превышен лимит групп вкладок (максимум 100)".into());
    }
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM tab_groups", [])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT OR REPLACE INTO tab_groups (id, name, color, collapsed)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(|e| e.to_string())?;
        for g in groups {
            let id = g.id.trim();
            if id.is_empty() || id.len() > 64 {
                continue;
            }
            let name: String = g.name.trim().chars().take(64).collect();
            let clean_name = if name.is_empty() {
                "Группа".to_string()
            } else {
                name
            };
            let color: String = g.color.trim().chars().take(32).collect();
            let clean_color = if color.is_empty() {
                "#E8E8ED".to_string()
            } else {
                color
            };
            let collapsed = if g.collapsed { 1i64 } else { 0i64 };
            stmt.execute(params![id, clean_name, clean_color, collapsed])
                .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(get_tab_groups(conn))
}

/* ---------- Bookmarks ---------- */

pub fn list_bookmarks(conn: &Connection) -> Vec<BookmarkItem> {
    let mut stmt = match conn.prepare(
        "SELECT id, url, title, favicon, created_at FROM bookmarks ORDER BY created_at DESC, id DESC",
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    stmt.query_map([], |row| {
        Ok(BookmarkItem {
            id: row.get(0)?,
            url: row.get(1)?,
            title: row.get(2)?,
            favicon: row.get(3)?,
            created_at: row.get(4)?,
        })
    })
    .map(|rows| rows.filter_map(Result::ok).collect())
    .unwrap_or_default()
}

pub fn upsert_bookmark(
    conn: &Connection,
    url: &str,
    title: &str,
    favicon: &str,
) -> Result<(), String> {
    if url.is_empty() || url.starts_with("kuro://") {
        return Err("Нельзя добавить системную страницу в закладки".into());
    }
    let now = now_unix();
    let clean_title = if title.trim().is_empty() { url } else { title.trim() };
    conn.execute(
        "INSERT INTO bookmarks (url, title, favicon, created_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(url) DO UPDATE SET title = excluded.title, favicon = excluded.favicon",
        params![url, clean_title, favicon, now],
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

pub fn remove_bookmark(conn: &Connection, url: &str) -> Result<(), String> {
    conn.execute("DELETE FROM bookmarks WHERE url = ?1", params![url])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/* ---------- Notes ---------- */

pub fn list_notes(conn: &Connection) -> Vec<NoteItem> {
    let mut stmt = match conn.prepare(
        "SELECT id, text, created_at FROM notes ORDER BY created_at DESC, id DESC",
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    stmt.query_map([], |row| {
        Ok(NoteItem {
            id: row.get(0)?,
            text: row.get(1)?,
            created_at: row.get(2)?,
        })
    })
    .map(|rows| rows.filter_map(Result::ok).collect())
    .unwrap_or_default()
}

pub fn add_note(conn: &Connection, text: &str) -> Result<(), String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let now = now_unix();
    conn.execute(
        "INSERT INTO notes (text, created_at) VALUES (?1, ?2)",
        params![trimmed, now],
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

pub fn delete_note(conn: &Connection, id: i64) -> Result<(), String> {
    conn.execute("DELETE FROM notes WHERE id = ?1", params![id])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/* ---------- Settings ---------- */

pub fn get_all_settings(conn: &Connection) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut stmt = match conn.prepare("SELECT key, value FROM settings") {
        Ok(s) => s,
        Err(_) => return map,
    };
    if let Ok(rows) = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    }) {
        for (k, v) in rows.flatten() {
            map.insert(k, v);
        }
    }
    map
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/* ---------- Downloads ---------- */

pub fn insert_download(
    conn: &Connection,
    url: &str,
    filename: &str,
    path: &str,
    total_bytes: i64,
) -> Result<DownloadItem, String> {
    let now = now_unix();
    conn.execute(
        "INSERT INTO downloads (url, filename, path, total_bytes, received_bytes, state, vt_status, created_at)
         VALUES (?1, ?2, ?3, ?4, 0, 'in_progress', 'pending', ?5)",
        params![url, filename, path, total_bytes, now],
    )
    .map_err(|e| e.to_string())?;
    let id = conn.last_insert_rowid();
    Ok(DownloadItem {
        id,
        url: url.to_string(),
        filename: filename.to_string(),
        path: path.to_string(),
        total_bytes,
        received_bytes: 0,
        state: "in_progress".to_string(),
        sha256: String::new(),
        vt_status: "pending".to_string(),
        vt_malicious: 0,
        vt_suspicious: 0,
        vt_total: 0,
        vt_summary: String::new(),
        ai_explanation: String::new(),
        created_at: now,
        speed_bps: 0,
        eta_secs: -1,
    })
}

pub fn mark_stale_downloads_interrupted(conn: &Connection) {
    let _ = conn.execute(
        "UPDATE downloads SET state = 'cancelled' WHERE state = 'in_progress'",
        [],
    );
}

pub fn update_download_progress(
    conn: &Connection,
    id: i64,
    received_bytes: i64,
    total_bytes: i64,
    state: &str,
) {
    let _ = conn.execute(
        "UPDATE downloads SET received_bytes = ?1, total_bytes = CASE WHEN ?2 > 0 THEN ?2 ELSE total_bytes END, state = ?3 WHERE id = ?4",
        params![received_bytes, total_bytes, state, id],
    );
}

#[allow(clippy::too_many_arguments)]
pub fn update_download_security(
    conn: &Connection,
    id: i64,
    sha256: &str,
    vt_status: &str,
    vt_malicious: i64,
    vt_suspicious: i64,
    vt_total: i64,
    vt_summary: &str,
    ai_explanation: &str,
) {
    let _ = conn.execute(
        "UPDATE downloads
         SET sha256 = ?1, vt_status = ?2, vt_malicious = ?3, vt_suspicious = ?4,
             vt_total = ?5, vt_summary = ?6, ai_explanation = ?7
         WHERE id = ?8",
        params![
            sha256,
            vt_status,
            vt_malicious,
            vt_suspicious,
            vt_total,
            vt_summary,
            ai_explanation,
            id
        ],
    );
}

pub fn get_download_by_id(conn: &Connection, id: i64) -> Option<DownloadItem> {
    conn.query_row(
        "SELECT id, url, filename, path, total_bytes, received_bytes, state, sha256,
                vt_status, vt_malicious, vt_suspicious, vt_total, vt_summary, ai_explanation, created_at
         FROM downloads WHERE id = ?1",
        params![id],
        |row| {
            Ok(DownloadItem {
                id: row.get(0)?,
                url: row.get(1)?,
                filename: row.get(2)?,
                path: row.get(3)?,
                total_bytes: row.get(4)?,
                received_bytes: row.get(5)?,
                state: row.get(6)?,
                sha256: row.get(7)?,
                vt_status: row.get(8)?,
                vt_malicious: row.get(9)?,
                vt_suspicious: row.get(10)?,
                vt_total: row.get(11)?,
                vt_summary: row.get(12)?,
                ai_explanation: row.get(13)?,
                created_at: row.get(14)?,
                speed_bps: 0,
                eta_secs: -1,
            })
        },
    )
    .ok()
}

pub fn list_downloads(conn: &Connection, limit: usize) -> Vec<DownloadItem> {
    let mut stmt = match conn.prepare(
        "SELECT id, url, filename, path, total_bytes, received_bytes, state, sha256,
                vt_status, vt_malicious, vt_suspicious, vt_total, vt_summary, ai_explanation, created_at
         FROM downloads ORDER BY created_at DESC, id DESC LIMIT ?1",
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    stmt.query_map(params![limit as i64], |row| {
        Ok(DownloadItem {
            id: row.get(0)?,
            url: row.get(1)?,
            filename: row.get(2)?,
            path: row.get(3)?,
            total_bytes: row.get(4)?,
            received_bytes: row.get(5)?,
            state: row.get(6)?,
            sha256: row.get(7)?,
            vt_status: row.get(8)?,
            vt_malicious: row.get(9)?,
            vt_suspicious: row.get(10)?,
            vt_total: row.get(11)?,
            vt_summary: row.get(12)?,
            ai_explanation: row.get(13)?,
            created_at: row.get(14)?,
            speed_bps: 0,
            eta_secs: -1,
        })
    })
    .map(|rows| rows.filter_map(Result::ok).collect())
    .unwrap_or_default()
}

pub fn delete_download_record(conn: &Connection, id: i64) -> Result<(), String> {
    conn.execute("DELETE FROM downloads WHERE id = ?1", params![id])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn clear_completed_downloads(conn: &Connection) -> Result<(), String> {
    conn.execute("DELETE FROM downloads WHERE state != 'in_progress'", [])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/* ---------- AI Chat History ---------- */

pub fn list_ai_messages(conn: &Connection, limit: usize) -> Vec<AiMessage> {
    let mut stmt = match conn.prepare(
        "SELECT id, role, content, attached_url, created_at
         FROM (SELECT id, role, content, attached_url, created_at FROM ai_messages ORDER BY id DESC LIMIT ?1)
         ORDER BY id ASC",
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    stmt.query_map(params![limit as i64], |row| {
        Ok(AiMessage {
            id: row.get(0)?,
            role: row.get(1)?,
            content: row.get(2)?,
            attached_url: row.get(3)?,
            created_at: row.get(4)?,
        })
    })
    .map(|rows| rows.filter_map(Result::ok).collect())
    .unwrap_or_default()
}

pub fn add_ai_message(
    conn: &Connection,
    role: &str,
    content: &str,
    attached_url: &str,
) -> Result<AiMessage, String> {
    let now = now_unix();
    conn.execute(
        "INSERT INTO ai_messages (role, content, attached_url, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![role, content, attached_url, now],
    )
    .map_err(|e| e.to_string())?;
    Ok(AiMessage {
        id: conn.last_insert_rowid(),
        role: role.to_string(),
        content: content.to_string(),
        attached_url: attached_url.to_string(),
        created_at: now,
    })
}

pub fn clear_ai_messages(conn: &Connection) -> Result<(), String> {
    conn.execute("DELETE FROM ai_messages", [])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/* ---------- Proxy / VPN Profiles ---------- */

pub fn list_proxy_profiles(conn: &Connection) -> Vec<ProxyProfile> {
    let mut stmt = match conn.prepare(
        "SELECT id, name, scheme, host, port, username, password, bypass_list, active
         FROM proxy_profiles ORDER BY id ASC",
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    stmt.query_map([], |row| {
        Ok(ProxyProfile {
            id: row.get(0)?,
            name: row.get(1)?,
            scheme: row.get(2)?,
            host: row.get(3)?,
            port: row.get::<_, i64>(4)? as u16,
            username: row.get(5)?,
            password: row.get(6)?,
            bypass_list: row.get(7)?,
            active: row.get::<_, i64>(8)? != 0,
        })
    })
    .map(|rows| rows.filter_map(Result::ok).collect())
    .unwrap_or_default()
}

pub fn get_active_proxy_profile(conn: &Connection) -> Option<ProxyProfile> {
    list_proxy_profiles(conn).into_iter().find(|p| p.active)
}

#[allow(clippy::too_many_arguments)]
pub fn add_proxy_profile(
    conn: &Connection,
    name: &str,
    scheme: &str,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    bypass_list: &str,
) -> Result<Vec<ProxyProfile>, String> {
    let clean_name = name.trim();
    let clean_host = host.trim();
    if clean_name.is_empty() {
        return Err("Укажите название профиля".into());
    }
    let clean_scheme = match scheme.trim().to_lowercase().as_str() {
        "http" => "http",
        "https" => "https",
        "socks5" => "socks5",
        _ => return Err("Поддерживаются только http, https и socks5".into()),
    };
    if clean_host.is_empty() || port == 0 {
        return Err("Укажите хост и порт прокси".into());
    }
    let bypass = if bypass_list.trim().is_empty() {
        "localhost;127.0.0.1"
    } else {
        bypass_list.trim()
    };
    conn.execute(
        "INSERT INTO proxy_profiles (name, scheme, host, port, username, password, bypass_list, active)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
        params![
            clean_name,
            clean_scheme,
            clean_host,
            port as i64,
            username.trim(),
            password,
            bypass
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(list_proxy_profiles(conn))
}

pub fn set_active_proxy_profile(
    conn: &mut Connection,
    profile_id: Option<i64>,
) -> Result<Option<ProxyProfile>, String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("UPDATE proxy_profiles SET active = 0", [])
        .map_err(|e| e.to_string())?;
    if let Some(id) = profile_id {
        tx.execute(
            "UPDATE proxy_profiles SET active = 1 WHERE id = ?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(get_active_proxy_profile(conn))
}

pub fn delete_proxy_profile(conn: &Connection, id: i64) -> Result<Vec<ProxyProfile>, String> {
    conn.execute("DELETE FROM proxy_profiles WHERE id = ?1", params![id])
        .map_err(|e| e.to_string())?;
    Ok(list_proxy_profiles(conn))
}

pub fn deactivate_all_proxies(conn: &Connection) {
    let _ = conn.execute("UPDATE proxy_profiles SET active = 0", []);
}

/* ---------- Security Audit Log & Encrypted Vault Helpers ---------- */

pub fn log_security_event(conn: &Connection, level: &str, category: &str, message: &str) {
    let now = now_unix();
    let msg: String = message.chars().take(500).collect();
    let _ = conn.execute(
        "INSERT INTO security_events (level, category, message, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![level, category, msg, now],
    );
    // Keep last 400 audit entries bounded
    let _ = conn.execute(
        "DELETE FROM security_events WHERE id NOT IN (SELECT id FROM security_events ORDER BY id DESC LIMIT 400)",
        [],
    );
}

pub fn list_security_events(conn: &Connection, limit: usize) -> Vec<SecurityEvent> {
    let mut stmt = match conn.prepare(
        "SELECT id, level, category, message, created_at FROM security_events ORDER BY id DESC LIMIT ?1",
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    stmt.query_map(params![limit as i64], |row| {
        Ok(SecurityEvent {
            id: row.get(0)?,
            level: row.get(1)?,
            category: row.get(2)?,
            message: row.get(3)?,
            created_at: row.get(4)?,
        })
    })
    .map(|rows| rows.filter_map(Result::ok).collect())
    .unwrap_or_default()
}

pub fn clear_security_events(conn: &Connection) -> Result<(), String> {
    conn.execute("DELETE FROM security_events", [])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn get_db_stats(conn: &Connection) -> DbStats {
    let count_of = |sql: &str| -> i64 {
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0)
    };
    let enc_settings = count_of("SELECT COUNT(*) FROM settings WHERE value LIKE 'enc:v1:%'");
    let enc_proxies = count_of("SELECT COUNT(*) FROM proxy_profiles WHERE password LIKE 'enc:v1:%'");
    DbStats {
        history_count: count_of("SELECT COUNT(*) FROM history"),
        bookmarks_count: count_of("SELECT COUNT(*) FROM bookmarks"),
        notes_count: count_of("SELECT COUNT(*) FROM notes"),
        downloads_count: count_of("SELECT COUNT(*) FROM downloads"),
        ai_messages_count: count_of("SELECT COUNT(*) FROM ai_messages"),
        proxies_count: count_of("SELECT COUNT(*) FROM proxy_profiles"),
        security_events_count: count_of("SELECT COUNT(*) FROM security_events"),
        encrypted_secrets_count: enc_settings + enc_proxies,
    }
}

pub fn panic_wipe_user_data(conn: &mut Connection) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM history", []).map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM ai_messages", []).map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM downloads", []).map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM session_tabs", []).map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM tab_groups", []).map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM site_zooms", []).map_err(|e| e.to_string())?;
    tx.execute("UPDATE proxy_profiles SET active = 0", []).map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())
}

pub fn migrate_plaintext_secrets(
    conn: &Connection,
    vault: &crate::crypto_vault::CryptoVault,
) -> usize {
    let mut migrated = 0usize;
    for key in ["vt_api_key", "ai_api_key", "sync_token", "sync_passphrase"] {
        let cur: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .ok();
        if let Some(val) = cur {
            if !val.is_empty() && !val.starts_with("enc:v1:") {
                if let Ok(enc) = vault.encrypt_secret(&val) {
                    if conn
                        .execute(
                            "UPDATE settings SET value = ?1 WHERE key = ?2",
                            params![enc, key],
                        )
                        .is_ok()
                    {
                        migrated += 1;
                    }
                }
            }
        }
    }
    if let Ok(mut stmt) = conn.prepare("SELECT id, password FROM proxy_profiles") {
        let rows: Vec<(i64, String)> = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map(|it| it.flatten().collect())
            .unwrap_or_default();
        for (id, pw) in rows {
            if !pw.is_empty() && !pw.starts_with("enc:v1:") {
                if let Ok(enc) = vault.encrypt_secret(&pw) {
                    if conn
                        .execute(
                            "UPDATE proxy_profiles SET password = ?1 WHERE id = ?2",
                            params![enc, id],
                        )
                        .is_ok()
                    {
                        migrated += 1;
                    }
                }
            }
        }
    }
    migrated
}

/* ---------- Cloud Sync Snapshot Export & Merge ---------- */

fn is_syncable_setting_key(key: &str) -> bool {
    matches!(
        key,
        "wallpaper"
            | "appearance_cfg"
            | "mono_google"
            | "force_dark_sites"
            | "auto_sleep_minutes"
            | "adblock_enabled"
            | "adblock_whitelist"
            | "custom_shortcuts"
    )
}

pub fn export_sync_payload(conn: &Connection) -> SyncPayload {
    let settings: HashMap<String, String> = get_all_settings(conn)
        .into_iter()
        .filter(|(k, v)| {
            is_syncable_setting_key(k)
                && !crate::crypto_vault::is_sensitive_setting_key(k)
                && !v.starts_with("enc:v1:")
        })
        .collect();

    SyncPayload {
        version: 1,
        exported_at: now_unix(),
        bookmarks: list_bookmarks(conn),
        notes: list_notes(conn),
        history: recent_history(conn, 200),
        settings,
    }
}

pub fn merge_sync_payload(conn: &mut Connection, remote: &SyncPayload) -> Result<(usize, usize, usize), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let mut merged_bm = 0usize;
    let mut merged_notes = 0usize;
    let mut merged_hist = 0usize;

    for bm in &remote.bookmarks {
        if bm.url.is_empty()
            || bm.url.starts_with("kuro://")
            || crate::hardening::validate_navigation_url(&bm.url).is_err()
        {
            continue;
        }
        let changed = tx
            .execute(
                "INSERT OR IGNORE INTO bookmarks (url, title, favicon, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![bm.url, bm.title, bm.favicon, bm.created_at],
            )
            .unwrap_or(0);
        merged_bm += changed;
    }

    for note in &remote.notes {
        let trimmed = note.text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(1) FROM notes WHERE text = ?1",
                params![trimmed],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if exists == 0 {
            if tx
                .execute(
                    "INSERT INTO notes (text, created_at) VALUES (?1, ?2)",
                    params![trimmed, note.created_at],
                )
                .is_ok()
            {
                merged_notes += 1;
            }
        }
    }

    for h in &remote.history {
        if h.url.is_empty()
            || h.url.starts_with("kuro://")
            || crate::hardening::validate_navigation_url(&h.url).is_err()
        {
            continue;
        }
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(1) FROM history WHERE url = ?1 AND visited_at = ?2",
                params![h.url, h.visited_at],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if exists == 0 {
            if tx
                .execute(
                    "INSERT INTO history (url, title, visited_at) VALUES (?1, ?2, ?3)",
                    params![h.url, h.title, h.visited_at],
                )
                .is_ok()
            {
                merged_hist += 1;
            }
        }
    }

    for (k, v) in &remote.settings {
        if !is_syncable_setting_key(k) {
            continue;
        }
        let _ = tx.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
            params![k, v],
        );
    }

    tx.commit().map_err(|e| e.to_string())?;
    Ok((merged_bm, merged_notes, merged_hist))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE history (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, title TEXT NOT NULL, visited_at INTEGER NOT NULL);
             CREATE TABLE session_tabs (position INTEGER PRIMARY KEY, tab_id INTEGER NOT NULL, url TEXT NOT NULL, title TEXT NOT NULL, favicon TEXT NOT NULL DEFAULT '', pinned INTEGER NOT NULL DEFAULT 0, is_active INTEGER NOT NULL DEFAULT 0, group_id TEXT NOT NULL DEFAULT '');
             CREATE TABLE site_zooms (domain TEXT PRIMARY KEY, zoom REAL NOT NULL);
             CREATE TABLE tab_groups (id TEXT PRIMARY KEY, name TEXT NOT NULL, color TEXT NOT NULL, collapsed INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE bookmarks (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL UNIQUE, title TEXT NOT NULL, favicon TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
             CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL, created_at INTEGER NOT NULL);
             CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE downloads (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, filename TEXT NOT NULL, path TEXT NOT NULL, total_bytes INTEGER NOT NULL DEFAULT 0, received_bytes INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'in_progress', sha256 TEXT NOT NULL DEFAULT '', vt_status TEXT NOT NULL DEFAULT 'pending', vt_malicious INTEGER NOT NULL DEFAULT 0, vt_suspicious INTEGER NOT NULL DEFAULT 0, vt_total INTEGER NOT NULL DEFAULT 0, vt_summary TEXT NOT NULL DEFAULT '', ai_explanation TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);",
        )
        .unwrap();
        conn
    }

    #[test]
    fn session_roundtrip_preserves_order_pinned_group_and_active() {
        let mut conn = mem_db();
        let tabs = vec![
            SessionTab {
                id: 3,
                url: "https://github.com".into(),
                title: "GitHub".into(),
                favicon: "https://github.com/favicon.ico".into(),
                pinned: true,
                group_id: "grp-work".into(),
            },
            SessionTab {
                id: 7,
                url: "https://youtube.com".into(),
                title: "YouTube".into(),
                favicon: "".into(),
                pinned: false,
                group_id: "".into(),
            },
        ];
        save_session(&mut conn, &tabs, 7).unwrap();
        let loaded = load_session(&conn);
        assert_eq!(loaded.tabs.len(), 2);
        assert_eq!(loaded.active_tab_id, Some(7));
        assert!(loaded.tabs[0].pinned);
        assert_eq!(loaded.tabs[0].id, 3);
        assert_eq!(loaded.tabs[0].group_id, "grp-work");
        assert_eq!(loaded.tabs[1].url, "https://youtube.com");
        assert_eq!(loaded.tabs[1].group_id, "");
    }

    #[test]
    fn schema_migration_adds_group_id_and_v120_tables_to_legacy_db() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE session_tabs (position INTEGER PRIMARY KEY, tab_id INTEGER NOT NULL, url TEXT NOT NULL, title TEXT NOT NULL, favicon TEXT NOT NULL DEFAULT '', pinned INTEGER NOT NULL DEFAULT 0, is_active INTEGER NOT NULL DEFAULT 0);
             INSERT INTO session_tabs (position, tab_id, url, title, favicon, pinned, is_active) VALUES (0, 1, 'https://example.com', 'Example', '', 0, 1);",
        )
        .unwrap();
        migrate_schema(&conn).unwrap();
        // Idempotent second run must also succeed
        migrate_schema(&conn).unwrap();

        let loaded = load_session(&conn);
        assert_eq!(loaded.tabs.len(), 1);
        assert_eq!(loaded.tabs[0].group_id, "");

        let updated = vec![SessionTab {
            id: 1,
            url: "https://example.com".into(),
            title: "Example".into(),
            favicon: "".into(),
            pinned: false,
            group_id: "g-1".into(),
        }];
        save_session(&mut conn, &updated, 1).unwrap();
        assert_eq!(load_session(&conn).tabs[0].group_id, "g-1");
    }

    #[test]
    fn site_zooms_normalization_clamping_and_reset() {
        let conn = mem_db();
        assert_eq!(extract_domain_from_url("https://GitHub.com/tauri-apps"), Some("github.com".into()));
        assert_eq!(extract_domain_from_url("YouTube.com"), Some("youtube.com".into()));
        assert_eq!(extract_domain_from_url("kuro://newtab"), None);

        let z1 = set_site_zoom(&conn, "https://GitHub.com/foo", 1.3).unwrap();
        assert_eq!(z1.get("github.com").copied(), Some(1.3));
        assert_eq!(get_site_zoom(&conn, "https://github.com/bar"), Some(1.3));

        // Clamp upper & lower bounds
        set_site_zoom(&conn, "youtube.com", 9.0).unwrap();
        assert_eq!(get_site_zoom(&conn, "https://youtube.com/watch?v=1"), Some(2.5));
        set_site_zoom(&conn, "docs.rs", 0.1).unwrap();
        assert_eq!(get_site_zoom(&conn, "docs.rs"), Some(0.5));

        // Reset to 1.0 removes entry cleanly
        let after_reset = set_site_zoom(&conn, "github.com", 1.0).unwrap();
        assert!(!after_reset.contains_key("github.com"));
        assert_eq!(get_site_zoom(&conn, "https://github.com"), None);
    }

    #[test]
    fn tab_groups_roundtrip_preserves_order_and_collapsed() {
        let mut conn = mem_db();
        let groups = vec![
            TabGroup {
                id: "g-dev".into(),
                name: "Разработка".into(),
                color: "#E8E8ED".into(),
                collapsed: false,
            },
            TabGroup {
                id: "g-media".into(),
                name: "Медиа".into(),
                color: "#8E8E98".into(),
                collapsed: true,
            },
        ];
        let saved = save_tab_groups(&mut conn, &groups).unwrap();
        assert_eq!(saved, groups);
        assert_eq!(get_tab_groups(&conn), groups);

        // Duplicate IDs replace cleanly without failing the transaction
        let dup_groups = vec![
            TabGroup {
                id: "g-dup".into(),
                name: "Старая".into(),
                color: "#111111".into(),
                collapsed: false,
            },
            TabGroup {
                id: "g-dup".into(),
                name: "Обновлённая".into(),
                color: "#FFFFFF".into(),
                collapsed: true,
            },
        ];
        let deduped = save_tab_groups(&mut conn, &dup_groups).unwrap();
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].name, "Обновлённая");
        assert!(deduped[0].collapsed);

        // Overwrite with empty list
        let empty = save_tab_groups(&mut conn, &[]).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn panic_wipe_clears_site_zooms_tab_groups_and_deactivates_proxies() {
        let mut conn = mem_db();
        conn.execute_batch(
            "CREATE TABLE ai_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, role TEXT NOT NULL, content TEXT NOT NULL, attached_url TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
             CREATE TABLE proxy_profiles (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, scheme TEXT NOT NULL, host TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 0, username TEXT NOT NULL DEFAULT '', password TEXT NOT NULL DEFAULT '', bypass_list TEXT NOT NULL DEFAULT 'localhost;127.0.0.1', active INTEGER NOT NULL DEFAULT 0);",
        )
        .unwrap();
        add_history(&conn, "https://private.example", "Private");
        set_site_zoom(&conn, "https://private.example", 1.5).unwrap();
        save_tab_groups(
            &mut conn,
            &[TabGroup {
                id: "g1".into(),
                name: "Secret".into(),
                color: "#E8E8ED".into(),
                collapsed: false,
            }],
        )
        .unwrap();
        add_proxy_profile(&conn, "P1", "socks5", "1.2.3.4", 1080, "", "", "").unwrap();
        set_active_proxy_profile(&mut conn, Some(1)).unwrap();

        panic_wipe_user_data(&mut conn).unwrap();
        assert!(recent_history(&conn, 10).is_empty());
        assert!(get_site_zooms(&conn).is_empty());
        assert!(get_tab_groups(&conn).is_empty());
        assert!(get_active_proxy_profile(&conn).is_none());
    }

    #[test]
    fn sync_export_and_merge_enforce_security_allowlist() {
        let mut conn = mem_db();
        set_setting(&conn, "wallpaper", "obsidian").unwrap();
        set_setting(&conn, "vt_api_key", "enc:v1:secret").unwrap();
        set_setting(&conn, "update_source", "fallen-ov/kuro-browser").unwrap();

        let exported = export_sync_payload(&conn);
        assert_eq!(exported.settings.get("wallpaper").map(String::as_str), Some("obsidian"));
        assert!(!exported.settings.contains_key("vt_api_key"));
        assert!(!exported.settings.contains_key("update_source"));

        let mut evil_settings = HashMap::new();
        evil_settings.insert("update_source".into(), "https://evil.example/update.json".into());
        evil_settings.insert("lockdown_mode".into(), "0".into());
        evil_settings.insert("mono_google".into(), "1".into());
        let remote = SyncPayload {
            version: 1,
            exported_at: 1,
            bookmarks: vec![
                BookmarkItem {
                    id: 1,
                    url: "javascript:alert(1)".into(),
                    title: "XSS".into(),
                    favicon: "".into(),
                    created_at: 1,
                },
                BookmarkItem {
                    id: 2,
                    url: "https://rust-lang.org".into(),
                    title: "Rust".into(),
                    favicon: "".into(),
                    created_at: 1,
                },
            ],
            notes: vec![],
            history: vec![],
            settings: evil_settings,
        };
        let (bm, _, _) = merge_sync_payload(&mut conn, &remote).unwrap();
        assert_eq!(bm, 1);
        let all = get_all_settings(&conn);
        assert_eq!(all.get("update_source").map(String::as_str), Some("fallen-ov/kuro-browser"));
        assert!(!all.contains_key("lockdown_mode"));
        assert_eq!(all.get("mono_google").map(String::as_str), Some("1"));
    }

    #[test]
    fn bookmarks_notes_settings_and_history_crud() {
        let conn = mem_db();
        upsert_bookmark(&conn, "https://rust-lang.org", "Rust", "").unwrap();
        upsert_bookmark(&conn, "https://rust-lang.org", "Rust Language", "fav.ico").unwrap();
        let bms = list_bookmarks(&conn);
        assert_eq!(bms.len(), 1);
        assert_eq!(bms[0].title, "Rust Language");
        remove_bookmark(&conn, "https://rust-lang.org").unwrap();
        assert!(list_bookmarks(&conn).is_empty());

        add_note(&conn, "Phase 2B test").unwrap();
        let notes = list_notes(&conn);
        assert_eq!(notes.len(), 1);
        delete_note(&conn, notes[0].id).unwrap();
        assert!(list_notes(&conn).is_empty());

        set_setting(&conn, "wallpaper", "street").unwrap();
        assert_eq!(get_all_settings(&conn).get("wallpaper").map(String::as_str), Some("street"));

        add_history(&conn, "https://example.com", "https://example.com");
        update_latest_history_title(&conn, "https://example.com", "Example Domain");
        let hist = recent_history(&conn, 10);
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].title, "Example Domain");
        clear_history(&conn).unwrap();
        assert!(recent_history(&conn, 10).is_empty());

        let dl = insert_download(&conn, "https://example.com/a.zip", "a.zip", "D:\\a.zip", 1024).unwrap();
        update_download_progress(&conn, dl.id, 1024, 1024, "completed");
        update_download_security(&conn, dl.id, "deadbeef", "clean", 0, 0, 70, "Чисто", "");
        let fetched = get_download_by_id(&conn, dl.id).unwrap();
        assert_eq!(fetched.state, "completed");
        assert_eq!(fetched.vt_status, "clean");
        assert_eq!(fetched.sha256, "deadbeef");
        clear_completed_downloads(&conn).unwrap();
        assert!(list_downloads(&conn, 10).is_empty());
    }
}
