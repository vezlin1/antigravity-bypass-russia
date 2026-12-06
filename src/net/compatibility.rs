//! Verify that exact hosts pins really bypass a preserved NRPT namespace.
//!
//! These checks use the system resolver after setup flushes its cache. Explicit
//! provider DNS and a successful local relay do not establish the application's
//! effective resolution path when another network tool owns the namespace.

#[cfg(any(windows, test))]
use super::rank::RankedHost;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(any(windows, test))]
use std::net::ToSocketAddrs;
#[cfg(any(windows, test))]
use std::sync::{mpsc, Arc};
use std::time::Duration;
#[cfg(any(windows, test))]
use std::time::Instant;

#[cfg(any(windows, test))]
const DNS_BUDGET: Duration = Duration::from_secs(3);
// Include thread startup and trust-store overhead in the outer deadline.
#[cfg(any(windows, test))]
const HTTP_BUDGET: Duration =
    super::health::PROBE_BUDGET.saturating_add(Duration::from_millis(500));

/// Check fallback coverage before changing hosts or retiring obsolete own rules.
#[cfg(any(windows, test))]
pub fn require_agent_pins(required: &[String], ranked: &[RankedHost]) -> Result<(), String> {
    selected_pins(required, ranked).map(|_| ())
}

/// Verify all required hosts in parallel, with one shared budget per phase.
/// DNS worker threads may outlive a timed-out platform lookup; the caller never
/// joins them, and at most the three allowlisted agent hosts can start a lookup.
#[cfg(any(windows, test))]
pub fn verify_agent_pins(required: &[String], ranked: &[RankedHost]) -> Result<(), String> {
    let pins = selected_pins(required, ranked)?;
    verify_with(
        &pins,
        |host| {
            (host, 443)
                .to_socket_addrs()
                .map(|addrs| addrs.collect())
                .map_err(|e| format!("системное разрешение имени: {e}"))
        },
        |addr, host| super::health::probe_ip(addr, host).map(|_| ()),
        DNS_BUDGET,
        HTTP_BUDGET,
    )
}

#[cfg(any(windows, test))]
fn selected_pins(
    required: &[String],
    ranked: &[RankedHost],
) -> Result<Vec<(String, Ipv4Addr)>, String> {
    let mut pins = Vec::new();
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();
    for name in required {
        let host = super::route_health::host_name(name);
        if !seen.insert(host.clone()) {
            continue;
        }
        if !super::provider::NRPT_AGENT.contains(&host.as_str()) {
            errors.push(format!("{host}: имя не входит в домены Antigravity"));
            continue;
        }
        let leaders: BTreeSet<_> = ranked
            .iter()
            .filter(|row| super::route_health::host_name(&row.host) == host)
            .filter_map(|row| row.ips.first().map(|(ip, _)| *ip))
            .collect();
        match leaders.len() {
            1 => pins.push((host, *leaders.first().unwrap())),
            0 => errors.push(format!(
                "{host}: нет проверенного IPv4 для hosts; правило другого приложения сохранено"
            )),
            _ => errors.push(format!(
                "{host}: неоднозначный адрес в проверенном рейтинге"
            )),
        }
    }
    if errors.is_empty() {
        Ok(pins)
    } else {
        Err(format!(
            "Совместимость через hosts не подтверждена: {}",
            errors.join("; ")
        ))
    }
}

#[cfg(any(windows, test))]
fn verify_resolved(host: &str, selected: Ipv4Addr, addresses: &[SocketAddr]) -> Result<(), String> {
    let actual: BTreeSet<_> = addresses.iter().map(SocketAddr::ip).collect();
    if actual.len() == 1 && actual.contains(&IpAddr::V4(selected)) {
        return Ok(());
    }
    let returned = if actual.is_empty() {
        "нет адресов".to_string()
    } else {
        actual
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    Err(format!(
        "{host}: системный DNS вернул {returned}; ожидался только IPv4 {selected}. Проверьте записи hosts и DNS другого обхода"
    ))
}

#[cfg(any(windows, test))]
fn verify_with(
    pins: &[(String, Ipv4Addr)],
    resolve: impl Fn(&str) -> Result<Vec<SocketAddr>, String> + Send + Sync + 'static,
    probe: impl Fn(SocketAddr, &str) -> Result<(), String> + Send + Sync + 'static,
    dns_budget: Duration,
    http_budget: Duration,
) -> Result<(), String> {
    if pins.is_empty() {
        return Ok(());
    }
    // Verify the complete returned address set before opening a socket: a
    // working IPv4 beside a foreign IPv6/second hosts entry does not prove that
    // Electron will select the working path.
    collect_results(run_checks(
        pins,
        dns_budget,
        "системный DNS: срок проверки истёк",
        move |host, ip| verify_resolved(host, ip, &resolve(host)?),
    ))?;
    collect_results(run_checks(
        pins,
        http_budget,
        "TLS/HTTP: срок проверки истёк",
        move |host, ip| probe((ip, 443).into(), host),
    ))
}

#[cfg(any(windows, test))]
fn run_checks(
    pins: &[(String, Ipv4Addr)],
    budget: Duration,
    timeout: &'static str,
    check: impl Fn(&str, Ipv4Addr) -> Result<(), String> + Send + Sync + 'static,
) -> Vec<(String, Result<(), String>)> {
    let deadline = Instant::now() + budget;
    let check = Arc::new(check);
    let (tx, rx) = mpsc::channel();
    let mut results = BTreeMap::new();
    for (host, ip) in pins {
        let host = host.clone();
        let failed_host = host.clone();
        let ip = *ip;
        let tx = tx.clone();
        let check = Arc::clone(&check);
        if let Err(error) = std::thread::Builder::new()
            .name("antigravity-hosts-check".into())
            .spawn(move || {
                let result = check(&host, ip);
                let _ = tx.send((host, result));
            })
        {
            results.insert(
                failed_host,
                Err(format!("не удалось запустить проверку: {error}")),
            );
        }
    }
    drop(tx);
    let mut unfinished = timeout;
    while results.len() < pins.len() {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok((host, result)) => {
                results.insert(host, result);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                unfinished = "проверка прервана";
                break;
            }
        }
    }
    pins.iter()
        .map(|(host, _)| {
            (
                host.clone(),
                results
                    .remove(host)
                    .unwrap_or_else(|| Err(unfinished.to_string())),
            )
        })
        .collect()
}

#[cfg(any(windows, test))]
fn collect_results(results: Vec<(String, Result<(), String>)>) -> Result<(), String> {
    let errors: Vec<_> = results
        .into_iter()
        .filter_map(|(host, result)| {
            result.err().map(|e| {
                if e.starts_with(&format!("{host}:")) {
                    e
                } else {
                    format!("{host}: {e}")
                }
            })
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Совместимость через hosts не подтверждена: {}. Чужие настройки сохранены",
            errors.join("; ")
        ))
    }
}

// ---------------------------------------------------------------------------
// Dead local loopback proxy inspection & safe backup-backed cleanup (#70, #91)
// and zapret / winws.exe DPI-conflict detection (#21).
// ---------------------------------------------------------------------------

#[allow(dead_code)]
pub mod local_proxy {
    use super::*;

    pub const LOOPBACK_PROBE_TIMEOUT: Duration = Duration::from_millis(300);

    const ALLOWLISTED_ENV_PROXY_KEYS: &[&str] = &[
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "AG_LS_PROXY",
        "CLOUD_CODE_URL",
    ];

    #[cfg(unix)]
    const ALLOWLISTED_UNIX_LOWER_ENV_KEYS: &[&str] = &["http_proxy", "https_proxy", "all_proxy"];

    const ALLOWLISTED_IDE_PRODUCTS: &[&str] = &[
        "Antigravity",
        "Antigravity IDE",
        "Google Antigravity",
        "Code",
        "Code - Insiders",
        "Cursor",
    ];

    const ALLOWLISTED_IDE_SETTING_KEYS: &[&str] = &["http.proxy", "jetski.cloudCodeUrl"];

    #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum ProxySettingSource {
        ProcessEnv,
        WindowsUserEnv,
        WindowsSystemEnv,
        WindowsWinInet,
        IdeSettingsJson,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DeadLocalProxy {
        pub source: ProxySettingSource,
        /// Allowlisted key name (e.g. `"HTTPS_PROXY"`, `"ProxyServer"`, `"http.proxy"`, `"jetski.cloudCodeUrl"`).
        pub key: String,
        /// Loopback `host:port` that refused TCP connection within `LOOPBACK_PROBE_TIMEOUT`.
        pub target: SocketAddr,
        /// Raw configured value for local UI & TOCTOU-checked cleanup (NEVER serialize into public JSON).
        pub raw_value: String,
        /// Path to `settings.json` when `source == IdeSettingsJson` (NEVER serialize into public JSON).
        pub file_path: Option<std::path::PathBuf>,
        /// Allowlisted product name when `source == IdeSettingsJson`.
        pub product: Option<String>,
    }

    /// Strictly privacy-safe summary of a dead local proxy for public `diagnostics.json`.
    /// Contains only allowlisted source/key/product identifiers and the loopback port number.
    #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
    pub struct DeadLocalProxySummary {
        pub source: ProxySettingSource,
        pub key: String,
        pub loopback_port: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub product: Option<String>,
    }

    impl DeadLocalProxy {
        pub fn safe_summary(&self) -> DeadLocalProxySummary {
            let key = if ALLOWLISTED_ENV_PROXY_KEYS
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&self.key))
                || self.key == "ProxyServer"
                || ALLOWLISTED_IDE_SETTING_KEYS.contains(&self.key.as_str())
            {
                self.key.clone()
            } else {
                "other".into()
            };
            let product = self.product.as_ref().and_then(|p| {
                ALLOWLISTED_IDE_PRODUCTS
                    .iter()
                    .find(|allowed| **allowed == p.as_str())
                    .map(|allowed| (*allowed).to_string())
            });
            DeadLocalProxySummary {
                source: self.source,
                key,
                loopback_port: self.target.port(),
                product,
            }
        }

        pub fn ui_description(&self) -> String {
            let where_text = match self.source {
                ProxySettingSource::ProcessEnv => format!("переменная окружения {}", self.key),
                ProxySettingSource::WindowsUserEnv => {
                    format!("пользовательская переменная Windows {}", self.key)
                }
                ProxySettingSource::WindowsSystemEnv => {
                    format!("системная переменная Windows {}", self.key)
                }
                ProxySettingSource::WindowsWinInet => {
                    "системный прокси Windows (WinINET ProxyServer)".into()
                }
                ProxySettingSource::IdeSettingsJson => {
                    let product = self.product.as_deref().unwrap_or("IDE");
                    if let Some(path) = &self.file_path {
                        format!("{} ({}, {})", self.key, product, path.display())
                    } else {
                        format!("{} ({})", self.key, product)
                    }
                }
            };
            format!(
                "Мёртвый локальный прокси {} → {} (соединение отклонено)",
                where_text, self.target
            )
        }
    }

    /// Parses loopback `SocketAddr` targets from proxy env values, URLs, bare `host:port`,
    /// or Windows WinINET semicolon-delimited `http=...;https=...` strings.
    /// Non-loopback endpoints are ignored.
    pub fn parse_loopback_targets(raw: &str) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for segment in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            // WinINET per-scheme form: `http=127.0.0.1:53129` or `https=localhost:8585`
            let expr = match segment.split_once('=') {
                Some((scheme, rest)) if !scheme.contains("://") && !rest.is_empty() => rest.trim(),
                _ => segment,
            };
            if let Some(addr) = parse_single_loopback_addr(expr) {
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        out
    }

    fn parse_single_loopback_addr(expr: &str) -> Option<SocketAddr> {
        let expr = expr.trim();
        if expr.is_empty() {
            return None;
        }
        if expr.contains("://") {
            let url = reqwest::Url::parse(expr).ok()?;
            let host = url.host_str()?;
            let port = url.port_or_known_default()?;
            if port == 0 {
                return None;
            }
            return loopback_socket_addr(host, port);
        }
        // Strip optional credentials (`user:pass@host:port`) and path (`host:port/path`).
        let no_creds = expr.rsplit_once('@').map_or(expr, |(_, rhs)| rhs);
        let authority = no_creds.split('/').next().unwrap_or(no_creds).trim();
        if let Ok(sock) = authority.parse::<SocketAddr>() {
            return (sock.ip().is_loopback() && sock.port() != 0).then_some(sock);
        }
        let (host, port_str) = authority.rsplit_once(':')?;
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        loopback_socket_addr(host.trim_matches(['[', ']']), port)
    }

    fn loopback_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
        let host = host.trim().trim_matches(['[', ']']);
        if host.eq_ignore_ascii_case("localhost") {
            return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
        let ip: IpAddr = host.parse().ok()?;
        ip.is_loopback().then_some(SocketAddr::new(ip, port))
    }

    pub fn probe_loopback_tcp(target: SocketAddr, timeout: Duration) -> bool {
        target.ip().is_loopback() && std::net::TcpStream::connect_timeout(&target, timeout).is_ok()
    }

    pub(super) struct ProxyCandidate {
        pub(super) source: ProxySettingSource,
        pub(super) key: String,
        pub(super) raw_value: String,
        pub(super) file_path: Option<std::path::PathBuf>,
        pub(super) product: Option<String>,
    }

    fn collect_env_candidates(out: &mut Vec<ProxyCandidate>) {
        #[cfg(unix)]
        let keys = ALLOWLISTED_ENV_PROXY_KEYS
            .iter()
            .chain(ALLOWLISTED_UNIX_LOWER_ENV_KEYS.iter())
            .copied();
        #[cfg(not(unix))]
        let keys = ALLOWLISTED_ENV_PROXY_KEYS.iter().copied();
        for key in keys {
            if let Ok(val) = std::env::var(key) {
                if !val.trim().is_empty() {
                    out.push(ProxyCandidate {
                        source: ProxySettingSource::ProcessEnv,
                        key: key.to_string(),
                        raw_value: val,
                        file_path: None,
                        product: None,
                    });
                }
            }
        }
    }

    fn ide_settings_paths() -> Vec<(&'static str, std::path::PathBuf)> {
        let mut out = Vec::new();
        #[cfg(windows)]
        {
            if let Some(appdata) = std::env::var_os("APPDATA") {
                let base = std::path::PathBuf::from(appdata);
                for &product in ALLOWLISTED_IDE_PRODUCTS {
                    let p = base.join(product).join("User").join("settings.json");
                    if p.is_file() {
                        out.push((product, p));
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let mut homes = crate::system::env::get_user_homes();
            if homes.is_empty() {
                homes.push(crate::system::env::expand_env_vars("~"));
            }
            for home in homes {
                for &product in ALLOWLISTED_IDE_PRODUCTS {
                    let p = home
                        .join("Library")
                        .join("Application Support")
                        .join(product)
                        .join("User")
                        .join("settings.json");
                    if p.is_file() && !out.iter().any(|(_, existing)| existing == &p) {
                        out.push((product, p));
                    }
                }
            }
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let mut homes = crate::system::env::get_user_homes();
            if homes.is_empty() {
                homes.push(crate::system::env::expand_env_vars("~"));
            }
            for home in homes {
                for &product in ALLOWLISTED_IDE_PRODUCTS {
                    let p = home
                        .join(".config")
                        .join(product)
                        .join("User")
                        .join("settings.json");
                    if p.is_file() && !out.iter().any(|(_, existing)| existing == &p) {
                        out.push((product, p));
                    }
                }
            }
        }
        out
    }

    pub(super) fn collect_settings_file_candidates(
        product: &str,
        path: &std::path::Path,
        out: &mut Vec<ProxyCandidate>,
    ) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let clean = text.trim_start_matches('\u{feff}');
        let Ok(Some(serde_json::Value::Object(map))) =
            jsonc_parser::parse_to_serde_value(clean, &Default::default())
        else {
            return;
        };
        for &key in ALLOWLISTED_IDE_SETTING_KEYS {
            if let Some(serde_json::Value::String(val)) = map.get(key) {
                if !val.trim().is_empty() {
                    out.push(ProxyCandidate {
                        source: ProxySettingSource::IdeSettingsJson,
                        key: key.to_string(),
                        raw_value: val.clone(),
                        file_path: Some(path.to_path_buf()),
                        product: Some(product.to_string()),
                    });
                }
            }
        }
    }

    #[cfg(windows)]
    mod win_proxy_reg {
        use super::*;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
            HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
        };

        const SYSTEM_ENV_PATH: &str =
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
        const WININET_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

        struct RegKey(HKEY);
        impl Drop for RegKey {
            fn drop(&mut self) {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        fn open(root: HKEY, subkey: &[u16], access: u32) -> Option<RegKey> {
            let mut handle: HKEY = std::ptr::null_mut();
            let code = unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, access, &mut handle) };
            (code == 0 && !handle.is_null()).then_some(RegKey(handle))
        }

        fn read_string(key: &RegKey, name: &str) -> Option<String> {
            let wname = wide(name);
            let mut kind = 0u32;
            let mut len = 0u32;
            let code = unsafe {
                RegQueryValueExW(
                    key.0,
                    wname.as_ptr(),
                    std::ptr::null_mut(),
                    &mut kind,
                    std::ptr::null_mut(),
                    &mut len,
                )
            };
            if code != 0
                || len == 0
                || len > 64 * 1024
                || (kind != REG_SZ && kind != REG_EXPAND_SZ)
            {
                return None;
            }
            let mut buf = vec![0u8; len as usize];
            let mut actual = len;
            if unsafe {
                RegQueryValueExW(
                    key.0,
                    wname.as_ptr(),
                    std::ptr::null_mut(),
                    &mut kind,
                    buf.as_mut_ptr(),
                    &mut actual,
                )
            } != 0
            {
                return None;
            }
            buf.truncate(actual as usize);
            let units: Vec<u16> = buf
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16(&units).ok()
        }

        fn read_dword(key: &RegKey, name: &str) -> Option<u32> {
            let wname = wide(name);
            let mut kind = 0u32;
            let mut val = 0u32;
            let mut len = 4u32;
            let code = unsafe {
                RegQueryValueExW(
                    key.0,
                    wname.as_ptr(),
                    std::ptr::null_mut(),
                    &mut kind,
                    (&mut val as *mut u32).cast(),
                    &mut len,
                )
            };
            (code == 0 && kind == REG_DWORD && len == 4).then_some(val)
        }

        pub(super) fn collect_registry_candidates(out: &mut Vec<ProxyCandidate>) {
            // User Environment
            let (root, subkey) = crate::system::user_context::environment_key();
            if let Some(key) = open(root, &subkey, KEY_READ) {
                for &name in ALLOWLISTED_ENV_PROXY_KEYS {
                    if let Some(val) = read_string(&key, name) {
                        if !val.trim().is_empty() {
                            out.push(ProxyCandidate {
                                source: ProxySettingSource::WindowsUserEnv,
                                key: name.to_string(),
                                raw_value: val,
                                file_path: None,
                                product: None,
                            });
                        }
                    }
                }
            }
            // System Environment
            let sys_subkey = wide(SYSTEM_ENV_PATH);
            if let Some(key) = open(HKEY_LOCAL_MACHINE, &sys_subkey, KEY_READ) {
                for &name in ALLOWLISTED_ENV_PROXY_KEYS {
                    if let Some(val) = read_string(&key, name) {
                        if !val.trim().is_empty() {
                            out.push(ProxyCandidate {
                                source: ProxySettingSource::WindowsSystemEnv,
                                key: name.to_string(),
                                raw_value: val,
                                file_path: None,
                                product: None,
                            });
                        }
                    }
                }
            }
            // WinINET ProxyEnable + ProxyServer
            let (inet_root, inet_subkey) =
                crate::system::user_context::user_registry_key(WININET_PATH);
            if let Some(key) = open(inet_root, &inet_subkey, KEY_READ) {
                if read_dword(&key, "ProxyEnable").unwrap_or(0) != 0 {
                    if let Some(val) = read_string(&key, "ProxyServer") {
                        if !val.trim().is_empty() {
                            out.push(ProxyCandidate {
                                source: ProxySettingSource::WindowsWinInet,
                                key: "ProxyServer".to_string(),
                                raw_value: val,
                                file_path: None,
                                product: None,
                            });
                        }
                    }
                }
            }
        }

        pub(super) fn delete_env_value_if_matches(
            system: bool,
            name: &str,
            expected: &str,
        ) -> Result<bool, String> {
            let (root, subkey) = if system {
                (HKEY_LOCAL_MACHINE, wide(SYSTEM_ENV_PATH))
            } else {
                crate::system::user_context::environment_key()
            };
            let Some(key) = open(root, &subkey, KEY_READ | KEY_SET_VALUE) else {
                return Err(format!("Нет прав на изменение реестра для {name}"));
            };
            if read_string(&key, name).as_deref() != Some(expected) {
                return Ok(false);
            }
            let wname = wide(name);
            let code = unsafe { RegDeleteValueW(key.0, wname.as_ptr()) };
            if code == 0 {
                Ok(true)
            } else {
                Err(format!("Не удалось удалить {name} из реестра (код {code})"))
            }
        }

        pub(super) fn disable_wininet_proxy_if_matches(
            expected_server: &str,
        ) -> Result<bool, String> {
            let (root, subkey) = crate::system::user_context::user_registry_key(WININET_PATH);
            let Some(key) = open(root, &subkey, KEY_READ | KEY_SET_VALUE) else {
                return Err("Нет прав на изменение параметров WinINET".into());
            };
            if read_dword(&key, "ProxyEnable").unwrap_or(0) == 0
                || read_string(&key, "ProxyServer").as_deref() != Some(expected_server)
            {
                return Ok(false);
            }
            let wname = wide("ProxyEnable");
            let zero = 0u32.to_le_bytes();
            let code = unsafe {
                RegSetValueExW(
                    key.0,
                    wname.as_ptr(),
                    0,
                    REG_DWORD,
                    zero.as_ptr(),
                    zero.len() as u32,
                )
            };
            if code == 0 {
                Ok(true)
            } else {
                Err(format!(
                    "Не удалось отключить ProxyEnable в WinINET (код {code})"
                ))
            }
        }
    }

    pub(super) fn evaluate_proxy_candidates(
        candidates: Vec<ProxyCandidate>,
        probe: impl Fn(SocketAddr) -> bool + Sync,
    ) -> Vec<DeadLocalProxy> {
        let mut expanded: Vec<(ProxyCandidate, SocketAddr)> = Vec::new();
        let mut unique_targets: BTreeSet<SocketAddr> = BTreeSet::new();
        for candidate in candidates {
            let targets = parse_loopback_targets(&candidate.raw_value);
            for target in targets {
                unique_targets.insert(target);
                expanded.push((
                    ProxyCandidate {
                        source: candidate.source,
                        key: candidate.key.clone(),
                        raw_value: candidate.raw_value.clone(),
                        file_path: candidate.file_path.clone(),
                        product: candidate.product.clone(),
                    },
                    target,
                ));
            }
        }
        if unique_targets.is_empty() {
            return Vec::new();
        }
        let probe_ref = &probe;
        let alive_map: BTreeMap<SocketAddr, bool> = std::thread::scope(|scope| {
            let handles: Vec<_> = unique_targets
                .into_iter()
                .map(|target| (target, scope.spawn(move || probe_ref(target))))
                .collect();
            handles
                .into_iter()
                .map(|(target, handle)| (target, handle.join().unwrap_or(false)))
                .collect()
        });
        let mut dead = Vec::new();
        for (candidate, target) in expanded {
            if !alive_map.get(&target).copied().unwrap_or(false) {
                let item = DeadLocalProxy {
                    source: candidate.source,
                    key: candidate.key,
                    target,
                    raw_value: candidate.raw_value,
                    file_path: candidate.file_path,
                    product: candidate.product,
                };
                if !dead.contains(&item) {
                    dead.push(item);
                }
            }
        }
        dead
    }

    /// Inspects allowlisted proxy/endpoint sources (`HTTP_PROXY`/`HTTPS_PROXY`/WinINET/
    /// VS Code & Antigravity `settings.json`) for loopback targets (e.g. `127.0.0.1:53129` #70,
    /// `127.0.0.1:8585` #91) and probes each unique target with a 300ms TCP connect check.
    pub fn detect_dead_local_proxies() -> Vec<DeadLocalProxy> {
        let mut candidates = Vec::new();
        collect_env_candidates(&mut candidates);
        #[cfg(windows)]
        win_proxy_reg::collect_registry_candidates(&mut candidates);
        for (product, path) in ide_settings_paths() {
            collect_settings_file_candidates(product, &path, &mut candidates);
        }
        evaluate_proxy_candidates(candidates, |target| {
            probe_loopback_tcp(target, LOOPBACK_PROBE_TIMEOUT)
        })
    }

    /// Privacy-safe dead local proxy findings ready for public `diagnostics.json`.
    pub fn detect_dead_local_proxies_safe() -> Vec<DeadLocalProxySummary> {
        detect_dead_local_proxies()
            .into_iter()
            .map(|item| item.safe_summary())
            .collect()
    }

    /// Removes an allowlisted key from a JSONC `settings.json` document while preserving
    /// comments, formatting, BOM, and unrelated keys. Returns `Ok(None)` if key is absent
    /// or its value no longer matches `expected_value`.
    pub fn remove_jsonc_setting_key(
        text: &str,
        key: &str,
        expected_value: &str,
    ) -> Result<Option<String>, String> {
        use jsonc_parser::cst::CstRootNode;
        if !ALLOWLISTED_IDE_SETTING_KEYS.contains(&key) {
            return Err(format!("Ключ {key} не входит в разрешённый список очистки"));
        }
        let bom = text.starts_with('\u{feff}');
        let clean = text.trim_start_matches('\u{feff}');
        if clean.trim().is_empty() {
            return Ok(None);
        }
        let parsed = jsonc_parser::parse_to_serde_value(clean, &Default::default())
            .map_err(|e| format!("settings.json не изменён: {e}"))?;
        let current = parsed
            .as_ref()
            .and_then(|v| v.as_object())
            .and_then(|obj| obj.get(key))
            .and_then(|v| v.as_str());
        if current != Some(expected_value) {
            return Ok(None);
        }
        let root = CstRootNode::parse(clean, &Default::default())
            .map_err(|e| format!("settings.json не изменён: {e}"))?;
        let Some(object) = root.value().and_then(|v| v.as_object()) else {
            return Err("settings.json должен быть JSON-объектом".into());
        };
        let Some(property) = object.get(key) else {
            return Ok(None);
        };
        property.remove();
        let updated = format!("{}{}", if bom { "\u{feff}" } else { "" }, root);
        // Validate result still parses cleanly as JSONC before returning.
        jsonc_parser::parse_to_serde_value(
            updated.trim_start_matches('\u{feff}'),
            &Default::default(),
        )
        .map_err(|e| format!("Проверка обновлённого settings.json: {e}"))?;
        Ok(Some(updated))
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ProxyCleanupResult {
        pub cleaned: Vec<String>,
        pub skipped: Vec<String>,
        pub backup_path: Option<std::path::PathBuf>,
    }

    /// Safely clears dead loopback proxy settings reported in `findings`.
    /// Writes a durable backup file in the user config directory BEFORE making any edit.
    pub fn cleanup_dead_local_proxies(
        findings: &[DeadLocalProxy],
    ) -> Result<ProxyCleanupResult, String> {
        if findings.is_empty() {
            return Ok(ProxyCleanupResult {
                cleaned: Vec::new(),
                skipped: Vec::new(),
                backup_path: None,
            });
        }
        crate::net::config::ensure_directory()?;
        cleanup_dead_local_proxies_in(findings, &crate::net::config::directory())
    }

    pub(super) fn cleanup_dead_local_proxies_in(
        findings: &[DeadLocalProxy],
        backup_dir: &std::path::Path,
    ) -> Result<ProxyCleanupResult, String> {
        if findings.is_empty() {
            return Ok(ProxyCleanupResult {
                cleaned: Vec::new(),
                skipped: Vec::new(),
                backup_path: None,
            });
        }
        std::fs::create_dir_all(backup_dir).map_err(|e| e.to_string())?;
        let ts = crate::net::route_health::now_ms();
        let backup_path = backup_dir.join(format!("dead-proxy-backup-{ts}.json"));
        let mut backup_entries = Vec::new();
        for item in findings {
            let original_file = item
                .file_path
                .as_deref()
                .and_then(|p| std::fs::read_to_string(p).ok());
            backup_entries.push(serde_json::json!({
                "source": item.source,
                "key": item.key,
                "target": item.target.to_string(),
                "raw_value": item.raw_value,
                "file_path": item.file_path.as_ref().map(|p| p.display().to_string()),
                "product": item.product,
                "original_file": original_file,
            }));
        }
        let backup_bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "timestamp_ms": ts,
            "entries": backup_entries,
        }))
        .map_err(|e| e.to_string())?;
        crate::system::fs_utils::robust_write_file(&backup_path, &backup_bytes)?;
        let _ = crate::net::config::inherit_directory_owner(&backup_path);

        let mut cleaned = Vec::new();
        let mut skipped = Vec::new();
        for item in findings {
            match item.source {
                ProxySettingSource::ProcessEnv => {
                    skipped.push(format!(
                        "{}: задана в текущей оболочке/сеансе — перезапустите терминал/IDE после очистки постоянных настроек",
                        item.key
                    ));
                }
                ProxySettingSource::WindowsUserEnv | ProxySettingSource::WindowsSystemEnv => {
                    #[cfg(windows)]
                    {
                        let system = item.source == ProxySettingSource::WindowsSystemEnv;
                        match win_proxy_reg::delete_env_value_if_matches(
                            system,
                            &item.key,
                            &item.raw_value,
                        ) {
                            Ok(true) => cleaned.push(format!(
                                "Удалена переменная {} ({})",
                                item.key, item.target
                            )),
                            Ok(false) => {
                                skipped.push(format!("{}: значение уже изменилось", item.key))
                            }
                            Err(err) => skipped.push(err),
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        skipped.push(format!("{}: очистка реестра Windows недоступна", item.key));
                    }
                }
                ProxySettingSource::WindowsWinInet => {
                    #[cfg(windows)]
                    {
                        match win_proxy_reg::disable_wininet_proxy_if_matches(&item.raw_value) {
                            Ok(true) => cleaned.push(format!(
                                "Отключён системный прокси Windows WinINET ({})",
                                item.target
                            )),
                            Ok(false) => {
                                skipped.push("WinINET: прокси уже отключён или изменён".into())
                            }
                            Err(err) => skipped.push(err),
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        skipped.push("WinINET: недоступно на этой ОС".into());
                    }
                }
                ProxySettingSource::IdeSettingsJson => {
                    let Some(path) = item.file_path.as_deref() else {
                        skipped.push(format!("{}: не указан путь settings.json", item.key));
                        continue;
                    };
                    let text = match std::fs::read_to_string(path) {
                        Ok(t) => t,
                        Err(e) => {
                            skipped.push(format!(
                                "{}: не прочитать {}: {e}",
                                item.key,
                                path.display()
                            ));
                            continue;
                        }
                    };
                    match remove_jsonc_setting_key(&text, &item.key, &item.raw_value) {
                        Ok(Some(updated)) => {
                            crate::system::fs_utils::guarded_write_file(
                                path,
                                Some(text.as_bytes()),
                                Some(updated.as_bytes()),
                            )?;
                            cleaned.push(format!(
                                "Удалён ключ {} ({}) из {}",
                                item.key,
                                item.target,
                                path.display()
                            ));
                        }
                        Ok(None) => skipped.push(format!(
                            "{}: значение уже отсутствует или изменено в {}",
                            item.key,
                            path.display()
                        )),
                        Err(err) => skipped.push(err),
                    }
                }
            }
        }

        Ok(ProxyCleanupResult {
            cleaned,
            skipped,
            backup_path: Some(backup_path),
        })
    }
}

#[allow(unused_imports)]
pub use local_proxy::{
    cleanup_dead_local_proxies, detect_dead_local_proxies, detect_dead_local_proxies_safe,
    parse_loopback_targets, probe_loopback_tcp, remove_jsonc_setting_key, DeadLocalProxy,
    DeadLocalProxySummary, ProxyCleanupResult, ProxySettingSource, LOOPBACK_PROBE_TIMEOUT,
};

/// Detection state for `zapret` (`winws.exe` / `WinDivert`, #21).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ZapretDetection {
    pub winws_running: bool,
    pub windivert_service_active: bool,
    pub zapret_service_active: bool,
}

impl ZapretDetection {
    pub fn detected(&self) -> bool {
        self.winws_running || self.zapret_service_active
    }
}

/// Detects whether `winws.exe` (`zapret`) or its `WinDivert` driver is currently active (#21).
pub fn detect_zapret() -> ZapretDetection {
    #[cfg(windows)]
    {
        let winws_running = crate::system::process::process_running_by_name("winws.exe");
        let zapret_service_active = crate::system::process::windows_service_active("zapret")
            || crate::system::process::windows_service_active("zapret-winws");
        let windivert_service_active = crate::system::process::windows_service_active("WinDivert")
            || crate::system::process::windows_service_active("WinDivert14");
        ZapretDetection {
            winws_running,
            windivert_service_active,
            zapret_service_active,
        }
    }
    #[cfg(not(windows))]
    {
        ZapretDetection::default()
    }
}

/// Returns true when an error message reflects TLS handshake disruption or unexpected
/// EOF characteristic of `zapret` / `winws.exe` DPI packet manipulation (#21).
pub fn is_tls_or_eof_error(error: &str) -> bool {
    let lower = error.to_lowercase();
    [
        "обрыв tls",
        "route_tls_failed",
        "tls",
        "unexpected eof",
        " eof",
        ": eof",
        "eof)",
        "connection reset",
        "handshake",
        "broken pipe",
        "ssl",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
        || lower.trim() == "eof"
}

fn format_zapret_warning(error: &str, state: ZapretDetection) -> Option<String> {
    if !state.detected() || !is_tls_or_eof_error(error) {
        return None;
    }
    let mut parts = Vec::new();
    if state.winws_running {
        parts.push("winws.exe");
    }
    if state.zapret_service_active {
        parts.push("служба zapret");
    }
    if state.windivert_service_active {
        parts.push("WinDivert");
    }
    Some(format!(
        "Обнаружен запущенный zapret ({}): агрессивные пресеты DPI-обхода могут вызывать обрывы TLS/EOF. Добавьте домены Google AI / IP релеев в исключения zapret или временно смените пресет",
        parts.join(", ")
    ))
}

/// If `error` looks like a TLS/EOF disruption and `winws.exe` (`zapret`) is active,
/// returns an actionable Russian warning (#21).
pub fn zapret_conflict_warning(error: &str) -> Option<String> {
    format_zapret_warning(error, detect_zapret())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(host: &str, ips: &[&str]) -> RankedHost {
        RankedHost {
            host: host.into(),
            ips: ips.iter().map(|ip| (ip.parse().unwrap(), 1)).collect(),
        }
    }

    #[test]
    fn fallback_requires_each_requested_host_and_uses_only_its_leader() {
        let one = super::super::provider::NRPT_AGENT[0];
        let two = super::super::provider::NRPT_AGENT[1];
        let rank = [row(one, &["192.0.2.1", "192.0.2.2"]), row(two, &[])];
        assert_eq!(
            selected_pins(&[one.into(), one.to_uppercase()], &rank).unwrap(),
            vec![(one.into(), "192.0.2.1".parse().unwrap())]
        );
        let error = require_agent_pins(&[one.into(), two.into()], &rank).unwrap_err();
        assert!(error.contains(two), "{error}");
        assert!(error.contains("нет проверенного IPv4"), "{error}");
        assert!(require_agent_pins(&["unrelated.test".into()], &rank).is_err());
        assert!(require_agent_pins(&[], &[]).is_ok());
        assert!(require_agent_pins(
            &[one.into()],
            &[row(one, &["192.0.2.1"]), row(one, &["192.0.2.2"])]
        )
        .is_err());
    }

    #[test]
    fn system_resolution_must_contain_only_the_selected_ipv4() {
        let selected = "192.0.2.1".parse().unwrap();
        assert!(verify_resolved(
            "agent.test",
            selected,
            &["192.0.2.1:443".parse().unwrap(); 2]
        )
        .is_ok());
        for addresses in [
            vec![],
            vec!["192.0.2.2:443".parse().unwrap()],
            vec![
                "192.0.2.1:443".parse().unwrap(),
                "192.0.2.2:443".parse().unwrap(),
            ],
            vec![
                "192.0.2.1:443".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap(),
            ],
            vec!["[::ffff:192.0.2.1]:443".parse().unwrap()],
        ] {
            let error = verify_resolved("agent.test", selected, &addresses).unwrap_err();
            assert!(error.contains("agent.test"), "{error}");
            assert!(error.contains("192.0.2.1"), "{error}");
        }
    }

    #[test]
    fn empty_fallback_does_not_query_dns_or_connect() {
        verify_with(
            &[],
            |_| panic!("unexpected DNS lookup"),
            |_, _| panic!("unexpected connection"),
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap();
    }

    #[test]
    fn verified_resolution_is_followed_by_the_same_address_tls_probe() {
        let host = super::super::provider::NRPT_AGENT[0];
        let pins = selected_pins(&[host.into()], &[row(host, &["192.0.2.1"])]).unwrap();
        let probed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&probed);
        verify_with(
            &pins,
            move |name| {
                assert_eq!(name, host);
                Ok(vec!["192.0.2.1:443".parse().unwrap()])
            },
            move |addr, name| {
                assert_eq!(addr, "192.0.2.1:443".parse().unwrap());
                assert_eq!(name, host);
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(probed.load(std::sync::atomic::Ordering::SeqCst));
        let error = verify_with(
            &pins,
            |_| Ok(vec!["192.0.2.1:443".parse().unwrap()]),
            |_, _| Err("TLS/certificate: test refusal".into()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(error.contains("TLS/certificate"), "{error}");
        assert!(error.contains(host), "{error}");
    }

    #[test]
    fn wrong_dns_path_skips_tls_and_slow_system_lookups_cannot_hold_the_caller() {
        let host = super::super::provider::NRPT_AGENT[0];
        let pins = selected_pins(&[host.into()], &[row(host, &["192.0.2.1"])]).unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        assert!(verify_with(
            &pins,
            |_| Ok(vec!["192.0.2.2:443".parse().unwrap()]),
            move |_, _| {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let (release, wait) = mpsc::channel::<()>();
        let wait = std::sync::Mutex::new(wait);
        let start = Instant::now();
        let error = verify_with(
            &pins,
            move |_| {
                let _ = wait.lock().unwrap().recv();
                Ok(vec!["192.0.2.1:443".parse().unwrap()])
            },
            |_, _| panic!("timed out DNS must not start a probe"),
            Duration::from_millis(40),
            Duration::from_secs(1),
        )
        .unwrap_err();
        release.send(()).unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(error.contains("срок проверки истёк"), "{error}");
    }

    #[test]
    fn multiple_slow_probes_share_one_caller_budget() {
        let pins: Vec<_> = super::super::provider::NRPT_AGENT
            .iter()
            .map(|host| ((*host).into(), "192.0.2.1".parse().unwrap()))
            .collect();
        let (release, wait) = mpsc::channel::<()>();
        let wait = std::sync::Mutex::new(wait);
        let start = Instant::now();
        let error = verify_with(
            &pins,
            |_| Ok(vec!["192.0.2.1:443".parse().unwrap()]),
            move |_, _| {
                let _ = wait.lock().unwrap().recv();
                Ok(())
            },
            Duration::from_secs(1),
            Duration::from_millis(40),
        )
        .unwrap_err();
        for _ in &pins {
            release.send(()).unwrap();
        }
        assert!(start.elapsed() < Duration::from_secs(1));
        for (host, _) in pins {
            assert!(error.contains(&host), "{error}");
        }
        assert!(error.contains("TLS/HTTP: срок проверки истёк"), "{error}");
    }

    #[test]
    fn loopback_proxy_parser_handles_urls_wininet_and_ignores_non_loopback() {
        assert_eq!(
            parse_loopback_targets("http://127.0.0.1:53129"),
            vec!["127.0.0.1:53129".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            parse_loopback_targets("http://127.0.0.1:8585/"),
            vec!["127.0.0.1:8585".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            parse_loopback_targets("http=127.0.0.1:53129;https=127.0.0.1:53129"),
            vec!["127.0.0.1:53129".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            parse_loopback_targets("http=localhost:7890;https=127.0.0.1:7891"),
            vec![
                "127.0.0.1:7890".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:7891".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert_eq!(
            parse_loopback_targets("socks5://user:secret@127.0.0.1:1080"),
            vec!["127.0.0.1:1080".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            parse_loopback_targets("http://[::1]:8080"),
            vec!["[::1]:8080".parse::<SocketAddr>().unwrap()]
        );
        // External/non-loopback proxies and Google endpoints must never be flagged.
        assert!(parse_loopback_targets("https://daily-cloudcode-pa.googleapis.com").is_empty());
        assert!(parse_loopback_targets("http://proxy.corp.local:3128").is_empty());
        assert!(parse_loopback_targets("10.0.0.1:8080").is_empty());
    }

    #[test]
    fn dead_loopback_proxy_probe_flags_closed_port_and_allows_live_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = listener.local_addr().unwrap();
        let dead_addr = {
            let temp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            temp.local_addr().unwrap()
        };
        let candidates = vec![
            local_proxy::ProxyCandidate {
                source: ProxySettingSource::WindowsWinInet,
                key: "ProxyServer".into(),
                raw_value: format!("http={live_addr}"),
                file_path: None,
                product: None,
            },
            local_proxy::ProxyCandidate {
                source: ProxySettingSource::WindowsUserEnv,
                key: "HTTPS_PROXY".into(),
                raw_value: format!("http://user:SECRET_PASS@{dead_addr}"),
                file_path: None,
                product: None,
            },
        ];
        let dead = local_proxy::evaluate_proxy_candidates(candidates, |target| {
            probe_loopback_tcp(target, LOOPBACK_PROBE_TIMEOUT)
        });
        drop(listener);
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].target, dead_addr);
        assert_eq!(dead[0].key, "HTTPS_PROXY");
        assert!(dead[0].ui_description().contains(&dead_addr.to_string()));
        assert!(!dead[0].ui_description().contains("SECRET_PASS"));

        // Privacy guarantee: safe_summary never leaks passwords, raw URLs, or paths.
        let summary_json = serde_json::to_string(&dead[0].safe_summary()).unwrap();
        assert!(!summary_json.contains("SECRET_PASS"), "{summary_json}");
        assert!(summary_json.contains(&dead_addr.port().to_string()), "{summary_json}");
    }

    #[test]
    fn jsonc_settings_cleanup_creates_backup_preserves_comments_and_removes_only_dead_key() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        let backup_dir = dir.path().join("backups");
        let original = "{\n  // keep this comment\n  \"editor.fontSize\": 14,\n  \"http.proxy\": \"http://127.0.0.1:53129\",\n  \"jetski.cloudCodeUrl\": \"http://127.0.0.1:8585\"\n}\n";
        std::fs::write(&settings, original).unwrap();

        let mut candidates = Vec::new();
        local_proxy::collect_settings_file_candidates("Antigravity", &settings, &mut candidates);
        assert_eq!(candidates.len(), 2);

        let dead = local_proxy::evaluate_proxy_candidates(candidates, |_| false);
        assert_eq!(dead.len(), 2);

        let result = local_proxy::cleanup_dead_local_proxies_in(&dead, &backup_dir).unwrap();
        assert_eq!(result.cleaned.len(), 2, "{result:?}");
        let backup = result.backup_path.unwrap();
        assert!(backup.is_file());
        let backup_text = std::fs::read_to_string(&backup).unwrap();
        assert!(backup_text.contains("127.0.0.1:53129"));
        assert!(backup_text.contains("127.0.0.1:8585"));

        let after = std::fs::read_to_string(&settings).unwrap();
        assert!(after.contains("// keep this comment"), "{after}");
        assert!(after.contains("\"editor.fontSize\": 14"), "{after}");
        assert!(!after.contains("53129"), "{after}");
        assert!(!after.contains("8585"), "{after}");
    }

    #[test]
    fn zapret_warning_triggers_only_on_tls_or_eof_errors_when_active() {
        let active = ZapretDetection {
            winws_running: true,
            windivert_service_active: true,
            zapret_service_active: false,
        };
        let inactive = ZapretDetection::default();

        assert!(is_tls_or_eof_error("обрыв TLS при проверке маршрута"));
        assert!(is_tls_or_eof_error("loadCodeAssist: unexpected EOF"));
        assert!(!is_tls_or_eof_error("порт 53 занят"));

        let warn = format_zapret_warning("обрыв TLS: unexpected EOF", active).unwrap();
        assert!(warn.contains("winws.exe"), "{warn}");
        assert!(warn.contains("WinDivert"), "{warn}");
        assert!(format_zapret_warning("порт 53 занят", active).is_none());
        assert!(format_zapret_warning("обрыв TLS", inactive).is_none());
    }
}
