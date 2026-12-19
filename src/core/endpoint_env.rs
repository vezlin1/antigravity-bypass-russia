//! Preserve the exact previous HKCU environment value, including its registry type.
#[cfg(windows)]
mod windows {
    use serde::{Deserialize, Serialize};
    use std::{fs, path::PathBuf};
    use windows_sys::Win32::System::Registry::*;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Value {
        kind: u32,
        data: Vec<u8>,
    }
    #[derive(Serialize, Deserialize)]
    struct Backup {
        schema: u32,
        original: Option<Value>,
        modified: Value,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }
    fn expected() -> Value {
        Value {
            kind: REG_SZ,
            data: wide(super::super::endpoint::DAILY_ENDPOINT)
                .into_iter()
                .flat_map(u16::to_le_bytes)
                .collect(),
        }
    }
    fn path() -> Result<PathBuf, String> {
        Ok(
            PathBuf::from(std::env::var_os("APPDATA").ok_or("APPDATA не задан")?)
                .join("AntigravityBypassRussia")
                .join("cli_endpoint.json"),
        )
    }
    fn read() -> Result<Option<Value>, String> {
        let (user_hive, environment) = crate::system::user_context::environment_key();
        let mut kind = 0;
        let mut length = 0;
        let code = unsafe {
            RegGetValueW(
                user_hive,
                environment.as_ptr(),
                wide("CLOUD_CODE_URL").as_ptr(),
                RRF_RT_ANY | RRF_NOEXPAND,
                &mut kind,
                std::ptr::null_mut(),
                &mut length,
            )
        };
        if code == 2 {
            return Ok(None);
        }
        if code != 0 || length > 64 * 1024 {
            return Err(format!("Чтение CLOUD_CODE_URL: {code}"));
        }
        let mut data = vec![0u8; length as usize];
        let code = unsafe {
            RegGetValueW(
                user_hive,
                environment.as_ptr(),
                wide("CLOUD_CODE_URL").as_ptr(),
                RRF_RT_ANY | RRF_NOEXPAND,
                &mut kind,
                data.as_mut_ptr().cast(),
                &mut length,
            )
        };
        if code != 0 {
            return Err(format!("Чтение CLOUD_CODE_URL: {code}"));
        }
        data.truncate(length as usize);
        Ok(Some(Value { kind, data }))
    }
    fn write(value: Option<&Value>) -> Result<(), String> {
        let (user_hive, environment) = crate::system::user_context::environment_key();
        let mut key = std::ptr::null_mut();
        let code = unsafe {
            RegCreateKeyExW(
                user_hive,
                environment.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        if code != 0 {
            return Err(format!("HKCU Environment: {code}"));
        }
        let code = unsafe {
            match value {
                Some(v) => RegSetValueExW(
                    key,
                    wide("CLOUD_CODE_URL").as_ptr(),
                    0,
                    v.kind,
                    v.data.as_ptr(),
                    v.data.len() as u32,
                ),
                None => RegDeleteValueW(key, wide("CLOUD_CODE_URL").as_ptr()),
            }
        };
        unsafe {
            RegCloseKey(key);
        }
        if code != 0 && code != 2 {
            return Err(format!("Запись CLOUD_CODE_URL: {code}"));
        }
        if read()?.as_ref() != value {
            return Err("CLOUD_CODE_URL: проверка записи не пройдена".into());
        }
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
        };
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                wide("Environment").as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                300,
                std::ptr::null_mut(),
            );
        }
        Ok(())
    }
    fn load(path: &std::path::Path) -> Result<Option<Backup>, String> {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let backup: Backup =
            serde_json::from_slice(&bytes).map_err(|e| format!("CLOUD_CODE_URL backup: {e}"))?;
        if backup.schema != 1
            || backup.modified != expected()
            || backup
                .original
                .as_ref()
                .is_some_and(|v| !matches!(v.kind, REG_SZ | REG_EXPAND_SZ))
        {
            return Err("Некорректный backup CLOUD_CODE_URL".into());
        }
        Ok(Some(backup))
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn backup_keeps_absence_and_original_registry_type_and_rejects_corruption() {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("backup.json");
            for original in [
                None,
                Some(Value {
                    kind: REG_EXPAND_SZ,
                    data: vec![37, 0, 65, 0, 37, 0, 0, 0],
                }),
            ] {
                let backup = Backup {
                    schema: 1,
                    original: original.clone(),
                    modified: expected(),
                };
                fs::write(&p, serde_json::to_vec(&backup).unwrap()).unwrap();
                assert_eq!(load(&p).unwrap().unwrap().original, original);
            }
            fs::write(&p, b"{broken").unwrap();
            assert!(load(&p).is_err());
        }
    }
    pub fn apply_if_default() -> Result<String, String> {
        if read()?
            .is_some_and(|value| !value_text(&value).is_some_and(|s| super::managed_endpoint(&s)))
        {
            return Ok("Пользовательский CLOUD_CODE_URL сохранён".into());
        }
        apply()
    }
    pub fn daily_configured() -> bool {
        read().is_ok_and(|value| value.as_ref() == Some(&expected()))
    }
    pub fn apply() -> Result<String, String> {
        let path = path()?;
        let current = read()?;
        let modified = expected();
        if current.as_ref() == Some(&modified) {
            return Ok("CLI endpoint уже настроен".into());
        }
        if let Some(backup) = load(&path)? {
            if current != backup.original {
                return Err("CLOUD_CODE_URL изменён пользователем; значение сохранено".into());
            }
        } else {
            if current
                .as_ref()
                .is_some_and(|v| !matches!(v.kind, REG_SZ | REG_EXPAND_SZ))
            {
                return Err("CLOUD_CODE_URL имеет неподдерживаемый тип; значение сохранено".into());
            }
            fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
            let backup = Backup {
                schema: 1,
                original: current.clone(),
                modified: modified.clone(),
            };
            crate::system::fs_utils::robust_write_file(
                &path,
                &serde_json::to_vec(&backup).map_err(|e| e.to_string())?,
            )?;
        }
        if read()? != current {
            return Err("CLOUD_CODE_URL изменился во время подготовки backup".into());
        }
        write(Some(&modified))?;
        Ok(
            "CLI CLOUD_CODE_URL настроен; прежнее значение сохранено. Откройте новый терминал."
                .into(),
        )
    }
    pub fn restore() -> Result<(), String> {
        let path = path()?;
        let Some(backup) = load(&path)? else {
            return Ok(());
        };
        let current = read()?;
        if current != backup.original {
            if current.as_ref() != Some(&backup.modified) {
                return Err(
                    "CLOUD_CODE_URL изменён после настройки; backup и текущее значение сохранены"
                        .into(),
                );
            }
            write(backup.original.as_ref())?;
        }
        fs::remove_file(path).map_err(|e| e.to_string())
    }

    fn automatic_path() -> PathBuf {
        crate::net::config::directory().join("automatic-endpoint.json")
    }
    fn value_text(value: &Value) -> Option<String> {
        if !matches!(value.kind, REG_SZ | REG_EXPAND_SZ) || value.data.len() % 2 != 0 {
            return None;
        }
        let chars: Vec<_> = value
            .data
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .take_while(|c| *c != 0)
            .collect();
        String::from_utf16(&chars).ok()
    }
    fn automatic_backup() -> Result<Option<Backup>, String> {
        match fs::read(automatic_path()) {
            Ok(bytes) => {
                let backup: Backup = serde_json::from_slice(&bytes)
                    .map_err(|_| "Повреждена копия автоматического endpoint")?;
                if backup.schema != 2
                    || !value_text(&backup.modified).is_some_and(|v| super::is_gateway_endpoint(&v))
                {
                    return Err("Неизвестный формат копии автоматического endpoint".into());
                }
                Ok(Some(backup))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    pub fn restore_gateway() -> Result<(), String> {
        let Some(backup) = automatic_backup()? else {
            return Ok(());
        };
        let current = read()?;
        if current != backup.original {
            if current.as_ref() != Some(&backup.modified) {
                return Err("CLOUD_CODE_URL изменён пользователем; копия сохранена".into());
            }
            write(backup.original.as_ref())?;
        }
        fs::remove_file(automatic_path()).map_err(|e| e.to_string())
    }
}

const LOOPBACK_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(300);

/// Parses a loopback HTTP(S) endpoint URL (e.g. `http://127.0.0.1:8585`,
/// `http://localhost:8585`, `http://[::1]:8585`) into a socket address.
pub fn parse_loopback_endpoint(value: &str) -> Option<std::net::SocketAddr> {
    let trimmed = value.trim();
    let (default_port, rest) = if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        (80u16, &trimmed[7..])
    } else if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        (443u16, &trimmed[8..])
    } else {
        return None;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (ip, port_str) = if let Some(after_bracket) = authority.strip_prefix("[::1]") {
        let port_part = if after_bracket.is_empty() {
            None
        } else {
            Some(after_bracket.strip_prefix(':')?)
        };
        (
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            port_part,
        )
    } else {
        let (host, port_part) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let ip = if host.eq_ignore_ascii_case("localhost") {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else {
            let v4: std::net::Ipv4Addr = host.parse().ok()?;
            if !v4.is_loopback() {
                return None;
            }
            std::net::IpAddr::V4(v4)
        };
        (ip, port_part)
    };
    let port = match port_str {
        Some(p) => {
            let parsed: u16 = p.parse().ok()?;
            if parsed == 0 {
                return None;
            }
            parsed
        }
        None => default_port,
    };
    Some(std::net::SocketAddr::new(ip, port))
}

/// Probes a loopback endpoint URL with a bounded TCP connect timeout.
/// Returns `None` for non-loopback URLs, `Some(true)` if a local listener is
/// reachable, and `Some(false)` when nothing accepts TCP connections (#91).
pub fn probe_loopback_endpoint(value: &str, timeout: std::time::Duration) -> Option<bool> {
    let addr = parse_loopback_endpoint(value)?;
    Some(std::net::TcpStream::connect_timeout(&addr, timeout).is_ok())
}

/// Returns `true` when `value` is a loopback HTTP(S) URL with no active local
/// listener responding within 300 ms (#91).
pub fn is_dead_loopback_endpoint(value: &str) -> bool {
    probe_loopback_endpoint(value, LOOPBACK_PROBE_TIMEOUT) == Some(false)
}

pub(super) fn is_known_managed_endpoint(value: &str) -> bool {
    matches!(
        value,
        "" | "https://cloudcode-pa.googleapis.com" | super::endpoint::DAILY_ENDPOINT
    ) || is_gateway_endpoint(value)
}

#[cfg_attr(not(any(windows, target_os = "macos", test)), allow(dead_code))]
pub(super) fn managed_endpoint(value: &str) -> bool {
    is_known_managed_endpoint(value) || is_dead_loopback_endpoint(value)
}
pub fn restore_gateway() -> Result<(), String> {
    #[cfg(windows)]
    {
        windows::restore_gateway()
    }
    #[cfg(target_os = "macos")]
    {
        super::endpoint_session::restore()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Ok(())
    }
}

pub fn apply_if_default() -> Result<String, String> {
    #[cfg(windows)]
    {
        windows::apply_if_default()
    }
    #[cfg(target_os = "macos")]
    {
        super::endpoint_macos::apply_if_default()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Ok(
            "CLOUD_CODE_URL для CLI: глобальная настройка на этой платформе не поддерживается"
                .into(),
        )
    }
}

pub fn daily_configured() -> bool {
    #[cfg(windows)]
    return windows::daily_configured();

    #[cfg(target_os = "macos")]
    return super::endpoint_macos::cli_configured();

    #[cfg(not(any(windows, target_os = "macos")))]
    false
}
pub fn restore() -> Result<(), String> {
    #[cfg(windows)]
    {
        windows::restore()
    }
    #[cfg(target_os = "macos")]
    {
        super::endpoint_macos::restore()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Ok(())
    }
}

/// Recognize only endpoints installed by versions 2.3.0/2.3.1, for migration.
pub(super) fn is_gateway_endpoint(value: &str) -> bool {
    (18443..=18463).any(|port| value == format!("http://127.0.0.1:{port}"))
}

#[cfg(test)]
mod loopback_guard_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};

    #[test]
    fn parses_valid_loopback_urls_and_rejects_external_or_malformed_urls() {
        assert_eq!(
            parse_loopback_endpoint("http://127.0.0.1:8585"),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8585))
        );
        assert_eq!(
            parse_loopback_endpoint("https://127.0.0.1:8585/v1/test"),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8585))
        );
        assert_eq!(
            parse_loopback_endpoint("HTTP://localhost:9000/"),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000))
        );
        assert_eq!(
            parse_loopback_endpoint("http://[::1]:8585"),
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8585))
        );
        for non_loopback in [
            "https://custom.example",
            "https://daily-cloudcode-pa.googleapis.com",
            "http://127.0.0.1.evil.test:8585",
            "http://192.168.1.1:8585",
            "http://127.0.0.1:0",
            "ftp://127.0.0.1:8585",
            "http://user@127.0.0.1:8585",
            "",
        ] {
            assert_eq!(parse_loopback_endpoint(non_loopback), None, "{non_loopback}");
        }
    }

    #[test]
    fn distinguishes_live_loopback_proxy_from_dead_leftover_endpoint() {
        // Bind an ephemeral loopback listener so we have a guaranteed live port.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = listener.local_addr().unwrap().port();
        let live_url = format!("http://127.0.0.1:{live_port}");
        assert!(!is_dead_loopback_endpoint(&live_url));
        assert!(!managed_endpoint(&live_url));

        // A bound socket that does not listen reserves the port while refusing
        // connections, so another parallel test cannot acquire it.
        let closed = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        closed
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        let closed_port = closed.local_addr().unwrap().as_socket().unwrap().port();
        let closed_url = format!("http://127.0.0.1:{closed_port}");
        assert!(is_dead_loopback_endpoint(&closed_url));
        assert!(managed_endpoint(&closed_url));

        // Non-loopback custom endpoints are never treated as dead loopback URLs.
        assert!(!is_dead_loopback_endpoint("https://custom.example"));
        assert!(!managed_endpoint("https://custom.example"));
    }
}
