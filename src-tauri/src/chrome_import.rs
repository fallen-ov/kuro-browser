use crate::hardening;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Serialize, Clone, Debug)]
pub struct ImportedChromeTab {
    pub url: String,
    pub title: String,
    pub pinned: bool,
    pub is_active: bool,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}

fn read_pickle_bytes<'a>(buf: &'a [u8], off: usize) -> Option<(&'a [u8], usize)> {
    let len = read_u32_le(buf, off)? as usize;
    let start = off + 4;
    let end = start.checked_add(len)?;
    let slice = buf.get(start..end)?;
    let aligned_len = (len + 3) & !3;
    let next = start.checked_add(aligned_len).unwrap_or(buf.len()).min(buf.len());
    Some((slice, next))
}

fn read_pickle_utf16(buf: &[u8], off: usize) -> Option<(String, usize)> {
    let char_len = read_u32_le(buf, off)? as usize;
    let start = off + 4;
    let byte_len = char_len.checked_mul(2)?;
    let end = start.checked_add(byte_len)?;
    let raw = buf.get(start..end)?;
    let mut u16s = Vec::with_capacity(char_len);
    for chunk in raw.chunks_exact(2) {
        u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let aligned = (byte_len + 3) & !3;
    let next = start.checked_add(aligned).unwrap_or(buf.len()).min(buf.len());
    Some((String::from_utf16_lossy(&u16s), next))
}

/// Parses a Chromium SNSS `Session_*` binary file and reconstructs open tabs, their order,
/// active tab, and pinned flags.
pub fn parse_chrome_snss_bytes(data: &[u8]) -> Vec<ImportedChromeTab> {
    if data.len() < 8 || &data[..4] != b"SNSS" {
        return vec![];
    }

    let mut pos = 8usize;
    let mut tab_win: HashMap<u32, u32> = HashMap::new();
    let mut tab_idx: HashMap<u32, i32> = HashMap::new();
    let mut tab_pinned: HashMap<u32, bool> = HashMap::new();
    let mut tab_sel_nav: HashMap<u32, i32> = HashMap::new();
    let mut tab_navs: HashMap<u32, HashMap<i32, (String, String)>> = HashMap::new();
    let mut win_sel_tab: HashMap<u32, i32> = HashMap::new();
    let mut closed_tabs: HashSet<u32> = HashSet::new();
    let mut closed_wins: HashSet<u32> = HashSet::new();
    let mut active_win: Option<u32> = None;

    while pos + 3 <= data.len() {
        let Some(size) = read_u16_le(data, pos) else {
            break;
        };
        pos += 2;
        let size = size as usize;
        if size == 0 || pos + size > data.len() {
            break;
        }
        let cmd_id = data[pos];
        let payload = &data[pos + 1..pos + size];
        pos += size;

        match cmd_id {
            // kCommandSetTabWindow
            0 if payload.len() >= 8 => {
                if let (Some(win_id), Some(tab_id)) =
                    (read_u32_le(payload, 0), read_u32_le(payload, 4))
                {
                    tab_win.insert(tab_id, win_id);
                    closed_tabs.remove(&tab_id);
                }
            }
            // kCommandSetTabIndexInWindow
            2 if payload.len() >= 8 => {
                if let (Some(tab_id), Some(idx)) =
                    (read_u32_le(payload, 0), read_i32_le(payload, 4))
                {
                    tab_idx.insert(tab_id, idx);
                }
            }
            // kCommandUpdateTabNavigation (Chromium Pickle)
            6 if payload.len() >= 12 => {
                let psize = read_u32_le(payload, 0).unwrap_or(0) as usize;
                let p_end = (4 + psize).min(payload.len());
                let p = &payload[4..p_end];
                if let (Some(tab_id), Some(nav_idx)) = (read_u32_le(p, 0), read_i32_le(p, 4)) {
                    if let Some((url_bytes, next_off)) = read_pickle_bytes(p, 8) {
                        let url_s = String::from_utf8_lossy(url_bytes).to_string();
                        let title = read_pickle_utf16(p, next_off)
                            .map(|(t, _)| t)
                            .unwrap_or_default();
                        tab_navs
                            .entry(tab_id)
                            .or_default()
                            .insert(nav_idx, (url_s, title));
                    }
                }
            }
            // kCommandSetSelectedNavigationIndex
            7 if payload.len() >= 8 => {
                if let (Some(tab_id), Some(nav_idx)) =
                    (read_u32_le(payload, 0), read_i32_le(payload, 4))
                {
                    tab_sel_nav.insert(tab_id, nav_idx);
                }
            }
            // kCommandSetSelectedTabInIndex
            8 if payload.len() >= 8 => {
                if let (Some(win_id), Some(idx)) =
                    (read_u32_le(payload, 0), read_i32_le(payload, 4))
                {
                    win_sel_tab.insert(win_id, idx);
                }
            }
            // kCommandSetPinnedState
            12 if payload.len() >= 5 => {
                if let Some(tab_id) = read_u32_le(payload, 0) {
                    tab_pinned.insert(tab_id, payload[4] != 0);
                }
            }
            // kCommandTabClosed
            16 if payload.len() >= 4 => {
                if let Some(tab_id) = read_u32_le(payload, 0) {
                    closed_tabs.insert(tab_id);
                }
            }
            // kCommandWindowClosed
            17 if payload.len() >= 4 => {
                if let Some(win_id) = read_u32_le(payload, 0) {
                    closed_wins.insert(win_id);
                }
            }
            // kCommandSetActiveWindow
            20 if payload.len() >= 4 => {
                active_win = read_u32_le(payload, 0);
            }
            _ => {}
        }
    }

    let mut rows: Vec<(u32, i32, u8, ImportedChromeTab)> = Vec::new();
    for (tid, navs) in &tab_navs {
        if closed_tabs.contains(tid) || navs.is_empty() {
            continue;
        }
        let wid = tab_win.get(tid).copied().unwrap_or(0);
        if wid != 0 && closed_wins.contains(&wid) {
            continue;
        }
        let sel_idx = tab_sel_nav
            .get(tid)
            .copied()
            .filter(|k| navs.contains_key(k))
            .or_else(|| navs.keys().max().copied());
        let Some(k) = sel_idx else { continue };
        let Some((url_s, title)) = navs.get(&k) else {
            continue;
        };
        if !(url_s.starts_with("http://") || url_s.starts_with("https://")) {
            continue;
        }
        if hardening::validate_navigation_url(url_s).is_err() {
            continue;
        }
        let idx = tab_idx.get(tid).copied().unwrap_or(9999);
        let pinned = tab_pinned.get(tid).copied().unwrap_or(false);
        let is_active = active_win.map_or(true, |aw| aw == wid)
            && win_sel_tab.get(&wid).copied() == Some(idx);

        rows.push((
            wid,
            idx,
            if pinned { 0 } else { 1 },
            ImportedChromeTab {
                url: url_s.clone(),
                title: if title.trim().is_empty() {
                    url_s.clone()
                } else {
                    title.trim().to_string()
                },
                pinned,
                is_active,
            },
        ));
    }

    rows.sort_by(|a, b| {
        let a_act_win = active_win.map_or(0u8, |aw| if a.0 == aw { 0 } else { 1 });
        let b_act_win = active_win.map_or(0u8, |aw| if b.0 == aw { 0 } else { 1 });
        a_act_win
            .cmp(&b_act_win)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.1.cmp(&b.1))
    });

    let mut out: Vec<ImportedChromeTab> = rows.into_iter().map(|r| r.3).collect();
    if !out.is_empty() && !out.iter().any(|t| t.is_active) {
        out[0].is_active = true;
    }
    out
}

fn read_file_shared(path: &Path) -> Result<Vec<u8>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        opts.share_mode(0x1 | 0x2 | 0x4);
    }
    let mut f = opts.open(path).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// Reads the user's local Google Chrome open tabs from `%LOCALAPPDATA%\Google\Chrome\User Data`.
/// Gracefully skips any locked live file and reads the newest accessible Chrome session snapshot.
pub fn read_local_chrome_tabs() -> Result<Vec<ImportedChromeTab>, String> {
    let local_app = std::env::var("LOCALAPPDATA")
        .map_err(|_| "Не найден каталог LOCALAPPDATA".to_string())?;
    let user_data = PathBuf::from(local_app)
        .join("Google")
        .join("Chrome")
        .join("User Data");
    if !user_data.exists() {
        return Err("Профиль Google Chrome не найден на этом ПК".into());
    }

    let mut candidate_files: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for profile in ["Default", "Profile 1", "Profile 2"] {
        let sess_dir = user_data.join(profile).join("Sessions");
        if let Ok(entries) = std::fs::read_dir(&sess_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("Session_") {
                    if let Ok(meta) = entry.metadata() {
                        if meta.len() > 8 {
                            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                            candidate_files.push((mtime, entry.path()));
                        }
                    }
                }
            }
        }
    }

    candidate_files.sort_by(|a, b| b.0.cmp(&a.0));

    for (_, path) in candidate_files {
        if let Ok(bytes) = read_file_shared(&path) {
            let tabs = parse_chrome_snss_bytes(&bytes);
            if !tabs.is_empty() {
                return Ok(tabs);
            }
        }
    }

    Err("Не удалось прочитать открытые вкладки Chrome (попробуйте на секунду закрыть Chrome и повторить).".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_chrome_snss_with_pinned_and_closed() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"SNSS");
        buf.extend_from_slice(&1u32.to_le_bytes());

        let push_cmd = |out: &mut Vec<u8>, id: u8, payload: &[u8]| {
            let sz = (payload.len() + 1) as u16;
            out.extend_from_slice(&sz.to_le_bytes());
            out.push(id);
            out.extend_from_slice(payload);
        };

        // Tab 10: window 1, index 0, pinned = true
        let mut p0 = Vec::new();
        p0.extend_from_slice(&1u32.to_le_bytes());
        p0.extend_from_slice(&10u32.to_le_bytes());
        push_cmd(&mut buf, 0, &p0);

        let mut p2 = Vec::new();
        p2.extend_from_slice(&10u32.to_le_bytes());
        p2.extend_from_slice(&0i32.to_le_bytes());
        push_cmd(&mut buf, 2, &p2);

        let mut p12 = Vec::new();
        p12.extend_from_slice(&10u32.to_le_bytes());
        p12.push(1u8);
        push_cmd(&mut buf, 12, &p12);

        // Navigation pickle for tab 10
        let url = b"https://click.ua/configurator";
        let title_u16: Vec<u16> = "Click".encode_utf16().collect();
        let mut pickle = Vec::new();
        pickle.extend_from_slice(&10u32.to_le_bytes());
        pickle.extend_from_slice(&0i32.to_le_bytes());
        pickle.extend_from_slice(&(url.len() as u32).to_le_bytes());
        pickle.extend_from_slice(url);
        while pickle.len() % 4 != 0 {
            pickle.push(0);
        }
        pickle.extend_from_slice(&(title_u16.len() as u32).to_le_bytes());
        for c in title_u16 {
            pickle.extend_from_slice(&c.to_le_bytes());
        }
        while pickle.len() % 4 != 0 {
            pickle.push(0);
        }
        let mut p6 = Vec::new();
        p6.extend_from_slice(&(pickle.len() as u32).to_le_bytes());
        p6.extend_from_slice(&pickle);
        push_cmd(&mut buf, 6, &p6);

        let tabs = parse_chrome_snss_bytes(&buf);
        assert_eq!(tabs.len(), 1);
        assert!(tabs[0].pinned);
        assert_eq!(tabs[0].url, "https://click.ua/configurator");
        assert_eq!(tabs[0].title, "Click");
    }
}
