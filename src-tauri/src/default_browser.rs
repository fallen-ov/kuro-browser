use crate::hardening;

/// Extracts a safe `http://` or `https://` URL passed on the command line when Windows launches
/// Kuro as the system's default web browser (e.g. `kuro.exe "https://example.com"`).
pub fn extract_cli_launch_url() -> Option<String> {
    for arg in std::env::args().skip(1) {
        let trimmed = arg.trim();
        let lower = trimmed.to_lowercase();
        if (lower.starts_with("http://") || lower.starts_with("https://"))
            && hardening::validate_navigation_url(trimmed).is_ok()
        {
            return Some(trimmed.to_string());
        }
    }
    None
}

#[cfg(windows)]
mod win_reg {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    type HKEY = isize;
    const HKEY_CURRENT_USER: HKEY = -2147483647i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: i32 = 0;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            h_key: HKEY,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const core::ffi::c_void,
            phk_result: *mut HKEY,
            lpdw_disposition: *mut u32,
        ) -> i32;

        fn RegOpenKeyExW(
            h_key: HKEY,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut HKEY,
        ) -> i32;

        fn RegSetValueExW(
            h_key: HKEY,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;

        fn RegQueryValueExW(
            h_key: HKEY,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;

        fn RegCloseKey(h_key: HKEY) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn set_reg_sz(subkey: &str, name: Option<&str>, value: &str) -> Result<(), String> {
        let sub_w = to_wide(subkey);
        let mut hkey: HKEY = 0;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_WRITE,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW({}) failed: {}", subkey, rc));
        }

        let name_w = name.map(to_wide);
        let name_ptr = name_w.as_ref().map_or(ptr::null(), |v| v.as_ptr());
        let val_w = to_wide(value);
        let byte_len = (val_w.len() * 2) as u32;
        let set_rc = unsafe {
            RegSetValueExW(
                hkey,
                name_ptr,
                0,
                REG_SZ,
                val_w.as_ptr() as *const u8,
                byte_len,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if set_rc != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW({}) failed: {}", subkey, set_rc));
        }
        Ok(())
    }

    fn query_reg_sz(subkey: &str, name: &str) -> Option<String> {
        let sub_w = to_wide(subkey);
        let mut hkey: HKEY = 0;
        let rc = unsafe {
            RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey)
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        let name_w = to_wide(name);
        let mut reg_type: u32 = 0;
        let mut buf = vec![0u16; 256];
        let mut cb_data = (buf.len() * 2) as u32;
        let qrc = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut cb_data,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if qrc != ERROR_SUCCESS || reg_type != REG_SZ {
            return None;
        }
        let u16_len = (cb_data as usize) / 2;
        let end = buf[..u16_len.min(buf.len())]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(u16_len.min(buf.len()));
        Some(String::from_utf16_lossy(&buf[..end]))
    }

    pub fn is_default_browser() -> bool {
        let http = query_reg_sz(
            r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice",
            "ProgId",
        )
        .unwrap_or_default();
        let https = query_reg_sz(
            r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
            "ProgId",
        )
        .unwrap_or_default();
        http.eq_ignore_ascii_case("KuroHTML") && https.eq_ignore_ascii_case("KuroHTML")
    }

    /// Registers Kuro under per-user `HKCU` Windows RegisteredApplications so Windows Settings
    /// lists Kuro cleanly under Default Apps (no UAC / Admin elevation required).
    pub fn register_kuro_browser_hkcu() -> Result<(), String> {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к kuro.exe: {}", e))?;
        let exe = exe_path.to_string_lossy().to_string();
        let icon_val = format!("\"{}\",0", exe);
        let open_cmd = format!("\"{}\" \"%1\"", exe);
        let launch_cmd = format!("\"{}\"", exe);

        // 1. ProgID handler (KuroHTML)
        set_reg_sz(r"Software\Classes\KuroHTML", None, "Kuro Browser Document")?;
        set_reg_sz(r"Software\Classes\KuroHTML\DefaultIcon", None, &icon_val)?;
        set_reg_sz(r"Software\Classes\KuroHTML\shell\open\command", None, &open_cmd)?;

        // 2. StartMenuInternet Client & Capabilities
        set_reg_sz(r"Software\Clients\StartMenuInternet\Kuro", None, "Kuro")?;
        set_reg_sz(
            r"Software\Clients\StartMenuInternet\Kuro\DefaultIcon",
            None,
            &icon_val,
        )?;
        set_reg_sz(
            r"Software\Clients\StartMenuInternet\Kuro\shell\open\command",
            None,
            &launch_cmd,
        )?;
        set_reg_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities",
            Some("ApplicationName"),
            "Kuro",
        )?;
        set_reg_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities",
            Some("ApplicationDescription"),
            "Kuro — монохромный браузер с AdBlock, AI и Kuro Guard",
        )?;
        set_reg_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities",
            Some("ApplicationIcon"),
            &icon_val,
        )?;
        set_reg_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities\URLAssociations",
            Some("http"),
            "KuroHTML",
        )?;
        set_reg_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities\URLAssociations",
            Some("https"),
            "KuroHTML",
        )?;
        set_reg_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities\FileAssociations",
            Some(".htm"),
            "KuroHTML",
        )?;
        set_reg_sz(
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities\FileAssociations",
            Some(".html"),
            "KuroHTML",
        )?;

        // 3. Register under RegisteredApplications
        set_reg_sz(
            r"Software\RegisteredApplications",
            Some("Kuro"),
            r"Software\Clients\StartMenuInternet\Kuro\Capabilities",
        )?;
        Ok(())
    }

    pub fn open_default_browser_settings() -> Result<(), String> {
        register_kuro_browser_hkcu()?;
        let op = to_wide("open");
        let deep = to_wide("ms-settings:defaultapps?registeredAppUser=Kuro");
        let rc = unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                op.as_ptr(),
                deep.as_ptr(),
                ptr::null(),
                ptr::null(),
                1,
            )
        };
        if rc <= 32 {
            let fallback = to_wide("ms-settings:defaultapps");
            let rc2 = unsafe {
                ShellExecuteW(
                    ptr::null_mut(),
                    op.as_ptr(),
                    fallback.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    1,
                )
            };
            if rc2 <= 32 {
                return Err("Не удалось открыть «Приложения по умолчанию» Windows".into());
            }
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod win_reg {
    pub fn is_default_browser() -> bool {
        false
    }
    pub fn register_kuro_browser_hkcu() -> Result<(), String> {
        Ok(())
    }
    pub fn open_default_browser_settings() -> Result<(), String> {
        Ok(())
    }
}

pub fn is_default_browser() -> bool {
    win_reg::is_default_browser()
}

pub fn register_kuro_browser_hkcu() -> Result<(), String> {
    win_reg::register_kuro_browser_hkcu()
}

pub fn open_default_browser_settings() -> Result<(), String> {
    win_reg::open_default_browser_settings()
}
