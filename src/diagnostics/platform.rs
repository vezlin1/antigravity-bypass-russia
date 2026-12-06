//! Read-only OS queries. Commands have deadlines; only validated fields leave this module.
use super::*;
use std::process::{Command, Stdio};

fn command(
    program: impl AsRef<std::ffi::OsStr>,
    args: &[&str],
    budget: Duration,
) -> Result<String, &'static str> {
    #[cfg(target_os = "linux")]
    let program = {
        let name = program.as_ref().to_str().ok_or("invalid_command")?;
        system::command::executable(name).map_err(|_| "command_unavailable")?
    };
    // A temporary output file avoids pipe deadlocks and inheriting a live reader on timeout.
    let mut output = tempfile::tempfile().map_err(|_| "temporary_file_failed")?;
    let mut child = system::process::no_window(&mut Command::new(program))
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(output.try_clone().map_err(|_| "temporary_file_failed")?)
        .spawn()
        .map_err(|_| "command_unavailable")?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return Err("query_failed"),
            Ok(None) if started.elapsed() < budget => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timeout");
            }
        }
    }
    output.seek(SeekFrom::Start(0)).map_err(|_| "read_failed")?;
    let mut bytes = Vec::new();
    output
        .take(MAX_TEXT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read_failed")?;
    if bytes.len() as u64 > MAX_TEXT {
        return Err("size_limit");
    }
    String::from_utf8(bytes).map_err(|_| "invalid_encoding")
}

#[cfg(windows)]
fn powershell(script: &str) -> Result<Value, &'static str> {
    let script = format!("[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); $ErrorActionPreference='Stop'; {script}");
    let text = command(
        system::powershell::executable().map_err(|_| "command_unavailable")?,
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        Duration::from_secs(10),
    )?;
    serde_json::from_str(text.trim_start_matches('\u{feff}').trim()).map_err(|_| "invalid_response")
}

#[cfg(any(windows, target_os = "macos", test))]
fn namespace(value: &str) -> Option<String> {
    let name = value.trim_start_matches('.').to_ascii_lowercase();
    if value == "."
        || net::provider::nrpt_domains().iter().any(|h| {
            let host = h.trim_start_matches('.');
            host == name || host.ends_with(&format!(".{name}"))
        })
    {
        Some(value.to_ascii_lowercase())
    } else {
        None
    }
}

#[cfg(any(windows, test))]
fn safe_windows(value: &Value, ips: &[Ipv4Addr]) -> Value {
    let dns: Vec<_> = value["dns"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|rule| {
            let namespace = namespace(rule["namespace"].as_str()?)?;
            let servers: Vec<IpAddr> = rule["servers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .flat_map(|s| s.split([';', ',', ' ']))
                .filter_map(|s| s.parse().ok())
                .collect();
            Some(json!({"namespace": namespace, "servers": servers}))
        })
        .collect();
    let routes: Vec<_> = value["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|route| {
            let (ip, prefix) = route["destination"].as_str()?.split_once('/')?;
            let ip: Ipv4Addr = ip.parse().ok()?;
            let prefix = prefix.parse::<u8>().ok()?;
            if !((ip.is_unspecified() && prefix == 0) || (prefix == 32 && ips.contains(&ip))) {
                return None;
            }
            let gateway: IpAddr = route["gateway"].as_str()?.parse().ok()?;
            Some(
                json!({"destination": format!("{ip}/{prefix}"), "gateway": gateway,
            "interface": route["interface"].as_u64(), "metric": route["metric"].as_u64()}),
            )
        })
        .collect();
    let selected: Vec<_> = value["selected"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let target: Ipv4Addr = row["target"].as_str()?.parse().ok()?;
            if !ips.contains(&target) {
                return None;
            }
            if row["ok"].as_bool() != Some(true) {
                return Some(json!({"target": target, "status": "query_failed"}));
            }
            let (ip, prefix) = row["destination"].as_str()?.split_once('/')?;
            let ip: Ipv4Addr = ip.parse().ok()?;
            let prefix = prefix.parse::<u8>().ok().filter(|p| *p <= 32)?;
            let gateway: IpAddr = row["gateway"].as_str()?.parse().ok()?;
            Some(
                json!({"target": target, "status": "ok", "destination": format!("{ip}/{prefix}"),
            "gateway": gateway, "interface": row["interface"].as_u64()}),
            )
        })
        .collect();
    json!({"status": "ok", "dns_query_ok": value["dns_ok"].as_bool(),
        "routes_query_ok": value["routes_ok"].as_bool(), "effective_dns": dns, "routes": routes,
        "selected_routes": selected})
}

/// The route Windows selects for each address, from the routing table itself
/// (`GetBestRoute`) instead of one `Find-NetRoute` call per address.
#[cfg(windows)]
fn selected_routes(ips: &[Ipv4Addr]) -> Value {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};
    let dotted = |raw: u32| Ipv4Addr::from(raw.to_ne_bytes());
    let rows: Vec<Value> = ips
        .iter()
        .map(|ip| {
            let mut row: MIB_IPFORWARDROW = unsafe { std::mem::zeroed() };
            let destination = u32::from_ne_bytes(ip.octets());
            if unsafe { GetBestRoute(destination, 0, &mut row) } != 0 {
                return json!({"target": ip.to_string(), "ok": false});
            }
            let prefix = u32::from_be(row.dwForwardMask).count_ones();
            json!({"target": ip.to_string(), "ok": true,
                "destination": format!("{}/{prefix}", dotted(row.dwForwardDest)),
                "gateway": dotted(row.dwForwardNextHop).to_string(),
                "interface": row.dwForwardIfIndex})
        })
        .collect();
    json!(rows)
}

#[cfg(windows)]
pub(super) fn network(ips: &[Ipv4Addr]) -> Value {
    let script = r#"
    $dnsOk=$true; $routesOk=$true; $dns=@(); $routes=@()
    try { $dns=@(Get-DnsClientNrptPolicy -Effective | ForEach-Object { $r=$_; foreach($n in $r.Namespace) {
        [pscustomobject]@{namespace=[string]$n; servers=@($r.NameServers | ForEach-Object { [string]$_ })}
    } }) } catch { $dnsOk=$false }
    try { $routes=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {
        [pscustomobject]@{destination=$_.DestinationPrefix; gateway=$_.NextHop; interface=$_.InterfaceIndex; metric=$_.RouteMetric}
    }) } catch { $routesOk=$false }
    [pscustomobject]@{dns_ok=$dnsOk; routes_ok=$routesOk; dns=$dns; routes=$routes} | ConvertTo-Json -Depth 6 -Compress
    "#;
    match powershell(script) {
        Ok(mut v) => {
            v["selected"] = selected_routes(ips);
            safe_windows(&v, ips)
        }
        Err(e) => unavailable(e),
    }
}

#[cfg(any(target_os = "macos", test))]
fn mac_field(line: &str) -> Option<(&str, &str)> {
    let (name, value) = line.split_once(':')?;
    Some((name.trim(), value.trim()))
}

#[cfg(any(target_os = "macos", test))]
fn mac_dns(text: &str) -> Value {
    let mut result = Vec::new();
    for block in text.split("resolver #").skip(1) {
        let domain = block
            .lines()
            .filter_map(mac_field)
            .find_map(|(name, value)| (name == "domain").then_some(value));
        let domain = match domain {
            Some(d) => match namespace(d.trim()) {
                Some(d) => d,
                None => continue,
            },
            None => ".".into(),
        };
        let mut servers = Vec::<IpAddr>::new();
        let mut port = None;
        for (name, value) in block.lines().filter_map(mac_field) {
            if name.starts_with("nameserver[") {
                if let Ok(ip) = value.parse() {
                    servers.push(ip);
                }
            } else if name == "port" {
                port = value.parse::<u16>().ok();
            }
        }
        result.push(json!({"namespace": domain, "servers": servers, "port": port}));
    }
    json!(result)
}

#[cfg(any(target_os = "macos", test))]
fn mac_route(text: &str) -> Value {
    let gateway = text
        .lines()
        .filter_map(mac_field)
        .find_map(|(name, value)| (name == "gateway").then_some(value))
        .and_then(|s| s.parse::<IpAddr>().ok());
    let interface = text
        .lines()
        .filter_map(mac_field)
        .find_map(|(name, value)| (name == "interface").then_some(value))
        .filter(|s| {
            static INTERFACE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
                regex::Regex::new(r"^(en|utun|ppp|bridge|lo)[0-9]{1,4}$").unwrap()
            });
            INTERFACE.is_match(s)
        });
    json!({"status": "ok", "gateway": gateway, "interface": interface})
}

#[cfg(target_os = "macos")]
pub(super) fn network(ips: &[Ipv4Addr]) -> Value {
    let dns = match command("/usr/sbin/scutil", &["--dns"], Duration::from_secs(3)) {
        Ok(text) => json!({"status": "ok", "effective_dns": mac_dns(&text)}),
        Err(e) => unavailable(e),
    };
    let mut routes = Vec::new();
    for address in
        std::iter::once("default".to_string()).chain(ips.iter().take(9).map(ToString::to_string))
    {
        let route = match command(
            "/sbin/route",
            &["-n", "get", &address],
            Duration::from_millis(900),
        ) {
            Ok(text) => mac_route(&text),
            Err(e) => unavailable(e),
        };
        routes.push(json!({"destination": address, "route": route}));
    }
    let files: Vec<_> = net::provider::nrpt_domains()
        .iter()
        .map(|h| h.trim_start_matches('.'))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|host| {
            let value = match read_limited(&Path::new("/etc/resolver").join(host), 16 * 1024) {
                Ok(bytes) => {
                    let servers: Vec<IpAddr> = String::from_utf8_lossy(&bytes)
                        .lines()
                        .filter_map(|line| {
                            let mut fields = line.split_whitespace();
                            (fields.next()? == "nameserver")
                                .then(|| fields.next()?.parse().ok())
                                .flatten()
                        })
                        .collect();
                    json!({"status": "ok", "servers": servers})
                }
                Err(e) => unavailable(e),
            };
            json!({"host": host, "resolver_file": value})
        })
        .collect();
    json!({"status": "ok", "dns": dns, "routes": routes, "resolver_files": files})
}

#[cfg(target_os = "linux")]
pub(super) fn network(_ips: &[Ipv4Addr]) -> Value {
    let routes = command("ip", &["route"], Duration::from_secs(2))
        .map(|out| json!({"status": "ok", "output": out.trim()}))
        .unwrap_or_else(|e| unavailable(&e));
    let dns = command("resolvectl", &["status"], Duration::from_secs(2))
        .or_else(|_| command("systemd-resolve", &["--status"], Duration::from_secs(2)))
        .map(|out| json!({"status": "ok", "output": out.trim()}))
        .unwrap_or_else(|_| {
            std::fs::read_to_string("/etc/resolv.conf")
                .map(|c| json!({"status": "ok", "resolv_conf": c.trim()}))
                .unwrap_or_else(|e| unavailable(&e.to_string()))
        });
    json!({"status": "ok", "dns": dns, "routes": routes})
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub(super) fn network(_ips: &[Ipv4Addr]) -> Value {
    unavailable("unsupported_platform")
}

pub(super) fn os_version() -> Value {
    #[cfg(windows)]
    {
        // Four registry values, read directly instead of starting PowerShell.
        match windows_version() {
            Ok((major, minor, build, revision)) => {
                json!({"status": "ok", "major": major, "minor": minor,
                "build": build, "revision": revision})
            }
            // Report a fixed reason; registry codes are not exported.
            Err(_) => unavailable("query_failed"),
        }
    }
    #[cfg(target_os = "macos")]
    {
        match command(
            "/usr/bin/sw_vers",
            &["-productVersion"],
            Duration::from_secs(2),
        ) {
            Ok(text) => json!({"status": "ok", "version": version_text(text.trim())}),
            Err(e) => unavailable(e),
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/etc/os-release") {
            let mut name = String::new();
            let mut version = String::new();
            for line in content.lines() {
                if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                    name = val.trim_matches('"').to_string();
                } else if let Some(val) = line.strip_prefix("VERSION_ID=") {
                    version = val.trim_matches('"').to_string();
                }
            }
            if !name.is_empty() {
                return json!({"status": "ok", "distro": name, "version": version});
            }
        }
        if let Ok(out) = command("uname", &["-sr"], Duration::from_secs(2)) {
            return json!({"status": "ok", "version": version_text(out.trim())});
        }
        unavailable("unsupported_platform")
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    unavailable("unsupported_platform")
}

#[cfg(windows)]
fn windows_version() -> Result<(u64, u64, u64, u64), String> {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let key = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let dword = |name: &str| -> Result<u64, String> {
        let mut value = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        let code = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                wide(name).as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        match code {
            0 => Ok(u64::from(value)),
            // Older builds lack UBR and the major/minor values; report 0 as
            // the former PowerShell query did, instead of failing the whole
            // version.
            ERROR_FILE_NOT_FOUND => Ok(0),
            _ => Err(format!("{name}: {code}")),
        }
    };
    // CurrentBuildNumber is stored as text.
    let mut text = [0u16; 32];
    let mut size = std::mem::size_of_val(&text) as u32;
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            wide("CurrentBuildNumber").as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            text.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if code != 0 {
        return Err(format!("CurrentBuildNumber: {code}"));
    }
    let length = text
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(text.len());
    let build = String::from_utf16_lossy(&text[..length])
        .trim()
        .parse::<u64>()
        .map_err(|e| format!("CurrentBuildNumber: {e}"))?;
    Ok((
        dword("CurrentMajorVersionNumber")?,
        dword("CurrentMinorVersionNumber")?,
        build,
        dword("UBR")?,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyTarget {
    Empty,
    Loopback(u16),
    External,
}

fn parse_single_proxy_target(raw: &str) -> ProxyTarget {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ProxyTarget::Empty;
    }
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    // Strip optional userinfo and path/query without keeping them.
    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("")
        .trim();
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return ProxyTarget::External;
        };
        let port = after.strip_prefix(':').unwrap_or("");
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host, port)
    } else {
        return ProxyTarget::External;
    };
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if is_loopback {
        if let Ok(port) = port_str.parse::<u16>() {
            if port > 0 {
                return ProxyTarget::Loopback(port);
            }
        }
    }
    ProxyTarget::External
}

/// Parses either a single URL (`http://127.0.0.1:53129`) or a Windows
/// `ProxyServer` list (`http=127.0.0.1:7890;https=127.0.0.1:7890`).
fn parse_proxy_targets(raw: &str) -> Vec<ProxyTarget> {
    let mut found = Vec::new();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return found;
    }
    if trimmed.contains('=') && !trimmed.contains("://") {
        for part in trimmed.split(';') {
            let value = part.split_once('=').map(|(_, v)| v).unwrap_or(part);
            let target = parse_single_proxy_target(value);
            if target != ProxyTarget::Empty && !found.contains(&target) {
                found.push(target);
            }
        }
    } else {
        let target = parse_single_proxy_target(trimmed);
        if target != ProxyTarget::Empty {
            found.push(target);
        }
    }
    found
}

fn probe_loopback_port(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

fn env_proxy_entries() -> Vec<(&'static str, String)> {
    const VARS: &[(&str, &str)] = &[
        ("HTTP_PROXY", "http_proxy"),
        ("HTTPS_PROXY", "https_proxy"),
        ("ALL_PROXY", "all_proxy"),
    ];
    let mut entries = Vec::new();
    for (upper, lower) in VARS {
        if let Some(val) = std::env::var(upper)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| std::env::var(lower).ok().filter(|v| !v.trim().is_empty()))
        {
            entries.push((*upper, val));
        }
    }
    entries
}

#[cfg(windows)]
fn system_proxy_raw() -> Option<(bool, Option<String>)> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (user_hive, key) = crate::system::user_context::user_registry_key(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
    );
    let mut enabled = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let code = unsafe {
        RegGetValueW(
            user_hive,
            key.as_ptr(),
            wide("ProxyEnable").as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut enabled as *mut u32).cast(),
            &mut size,
        )
    };
    if code != 0 {
        return None;
    }
    if enabled == 0 {
        return Some((false, None));
    }
    let mut text = [0u16; 512];
    let mut text_size = std::mem::size_of_val(&text) as u32;
    let server_code = unsafe {
        RegGetValueW(
            user_hive,
            key.as_ptr(),
            wide("ProxyServer").as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            text.as_mut_ptr().cast(),
            &mut text_size,
        )
    };
    let server = if server_code == 0 {
        let len = text.iter().position(|&u| u == 0).unwrap_or(text.len());
        Some(String::from_utf16_lossy(&text[..len]))
    } else {
        None
    };
    Some((true, server))
}

#[cfg(target_os = "macos")]
fn system_proxy_raw() -> Option<(bool, Option<String>)> {
    let text = command("/usr/sbin/scutil", &["--proxy"], Duration::from_secs(2)).ok()?;
    let mut http_on = false;
    let mut https_on = false;
    let mut http_host = None;
    let mut http_port = None;
    let mut https_host = None;
    let mut https_port = None;
    for (key, value) in text.lines().filter_map(mac_field) {
        match key {
            "HTTPEnable" => http_on = value == "1",
            "HTTPSEnable" => https_on = value == "1",
            "HTTPProxy" => http_host = Some(value.to_owned()),
            "HTTPPort" => http_port = value.parse::<u16>().ok(),
            "HTTPSProxy" => https_host = Some(value.to_owned()),
            "HTTPSPort" => https_port = value.parse::<u16>().ok(),
            _ => {}
        }
    }
    if !http_on && !https_on {
        return Some((false, None));
    }
    let mut parts = Vec::new();
    if http_on {
        if let (Some(h), Some(p)) = (http_host, http_port) {
            parts.push(format!("http={h}:{p}"));
        }
    }
    if https_on {
        if let (Some(h), Some(p)) = (https_host, https_port) {
            parts.push(format!("https={h}:{p}"));
        }
    }
    Some((true, (!parts.is_empty()).then(|| parts.join(";"))))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn system_proxy_raw() -> Option<(bool, Option<String>)> {
    None
}

fn summarize_proxy_environment(
    env_vars: &[(&str, String)],
    cloud_code_url: Option<&str>,
    system_proxy: Option<(bool, Option<String>)>,
    probe: impl Fn(u16) -> bool,
) -> (Value, Vec<String>) {
    let mut env_reports = Vec::new();
    let mut dead_labels = Vec::new();

    for (var, raw) in env_vars {
        for target in parse_proxy_targets(raw) {
            match target {
                ProxyTarget::Loopback(port) => {
                    let reachable = probe(port);
                    if !reachable {
                        dead_labels.push(format!("{var}=127.0.0.1:{port}"));
                    }
                    env_reports.push(json!({
                        "var": var,
                        "loopback": true,
                        "loopback_port": port,
                        "tcp_reachable": reachable
                    }));
                }
                ProxyTarget::External => {
                    env_reports.push(json!({
                        "var": var,
                        "loopback": false
                    }));
                }
                ProxyTarget::Empty => {}
            }
        }
    }

    let cloud_code_summary = cloud_code_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            if raw.eq_ignore_ascii_case(crate::core::endpoint::DAILY_ENDPOINT) {
                json!({"kind": "daily"})
            } else if raw.eq_ignore_ascii_case("https://cloudcode-pa.googleapis.com") {
                json!({"kind": "primary"})
            } else if let ProxyTarget::Loopback(port) = parse_single_proxy_target(raw) {
                let reachable = probe(port);
                if !reachable {
                    dead_labels.push(format!("CLOUD_CODE_URL=127.0.0.1:{port}"));
                }
                json!({"kind": "loopback", "loopback_port": port, "tcp_reachable": reachable})
            } else {
                json!({"kind": "custom"})
            }
        });

    let system_summary = match system_proxy {
        Some((false, _)) => json!({"enabled": false}),
        Some((true, Some(raw))) => {
            let mut entries = Vec::new();
            for target in parse_proxy_targets(&raw) {
                match target {
                    ProxyTarget::Loopback(port) => {
                        let reachable = probe(port);
                        if !reachable {
                            dead_labels.push(format!("системный прокси 127.0.0.1:{port}"));
                        }
                        entries.push(json!({
                            "loopback": true,
                            "loopback_port": port,
                            "tcp_reachable": reachable
                        }));
                    }
                    ProxyTarget::External => {
                        entries.push(json!({"loopback": false}));
                    }
                    ProxyTarget::Empty => {}
                }
            }
            json!({"enabled": true, "targets": entries})
        }
        Some((true, None)) => json!({"enabled": true, "targets": []}),
        None => json!({"status": "not_queried"}),
    };

    let report = json!({
        "status": "ok",
        "env_proxies": env_reports,
        "cloud_code_url": cloud_code_summary,
        "system_proxy": system_summary,
        "dead_local_proxy_detected": !dead_labels.is_empty()
    });
    (report, dead_labels)
}

pub(super) fn proxy_environment() -> Value {
    let env_vars = env_proxy_entries();
    let cloud_code_url = std::env::var("CLOUD_CODE_URL").ok();
    let system_proxy = system_proxy_raw();
    let (mut report, _) = summarize_proxy_environment(
        &env_vars,
        cloud_code_url.as_deref(),
        system_proxy,
        probe_loopback_port,
    );
    let compat_dead = net::compatibility::detect_dead_local_proxies_safe();
    if let Some(map) = report.as_object_mut() {
        let already_dead = map
            .get("dead_local_proxy_detected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        map.insert(
            "dead_local_proxy_detected".into(),
            json!(already_dead || !compat_dead.is_empty()),
        );
        map.insert("dead_local_proxies".into(), json!(compat_dead));
    }
    report
}

pub(super) fn dead_local_proxies() -> Vec<String> {
    let env_vars = env_proxy_entries();
    let cloud_code_url = std::env::var("CLOUD_CODE_URL").ok();
    let system_proxy = system_proxy_raw();
    summarize_proxy_environment(
        &env_vars,
        cloud_code_url.as_deref(),
        system_proxy,
        probe_loopback_port,
    )
    .1
}

/// Checks whether the user's environment is configured to use the `daily`
/// Cloud Code endpoint (`CLOUD_CODE_URL` env/registry/LaunchAgent/environment.d).
pub(super) fn daily_endpoint_configured() -> bool {
    let daily = crate::core::endpoint::DAILY_ENDPOINT;
    if std::env::var("CLOUD_CODE_URL")
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(daily))
    {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::{
            RegGetValueW, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
        };
        let (user_hive, environment) = crate::system::user_context::environment_key();
        let name: Vec<u16> = "CLOUD_CODE_URL".encode_utf16().chain([0]).collect();
        let mut buf = [0u16; 256];
        let mut size = std::mem::size_of_val(&buf) as u32;
        let code = unsafe {
            RegGetValueW(
                user_hive,
                environment.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if code == 0 {
            let len = buf.iter().position(|&u| u == 0).unwrap_or(buf.len());
            if String::from_utf16_lossy(&buf[..len])
                .trim()
                .eq_ignore_ascii_case(daily)
            {
                return true;
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let home = crate::system::env::expand_env_vars("~");
        let plist = home
            .join("Library")
            .join("LaunchAgents")
            .join("com.antigravity.bypass.daily-endpoint.plist");
        if plist.is_file() {
            return true;
        }
        for profile in [".zshenv", ".bash_profile"] {
            if fs::read_to_string(home.join(profile))
                .ok()
                .is_some_and(|text| text.contains(daily))
            {
                return true;
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let home = crate::system::env::expand_env_vars("~");
        let env_d = home
            .join(".config")
            .join("environment.d")
            .join("90-antigravity-bypass.conf");
        if fs::read_to_string(env_d)
            .ok()
            .is_some_and(|text| text.contains(daily))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn native_windows_queries_match_the_system() {
        let (major, _, build, _) = windows_version().unwrap();
        assert_eq!(major, 10);
        assert!(build >= 10240);
        let loopback = selected_routes(&[Ipv4Addr::LOCALHOST]);
        assert_eq!(loopback[0]["ok"], true);
        assert_eq!(loopback[0]["destination"], "127.0.0.1/32");
        assert_eq!(loopback[0]["gateway"], "0.0.0.0");
    }

    #[test]
    fn os_queries_export_only_relevant_names_and_typed_addresses() {
        let v = json!({"dns_ok": true, "routes_ok": true, "SECRET": "SECRET_USER",
            "dns": [{"namespace": ".googleapis.com", "servers": ["127.0.0.53;::1", "SECRET_TOKEN"]},
                {"namespace": "SECRET.corp", "servers": ["10.0.0.1"]}],
            "routes": [{"destination": "0.0.0.0/0", "gateway": "192.168.0.1", "interface": 12, "metric": 5},
                {"destination": "10.0.0.0/24", "gateway": "10.0.0.1"}]});
        let result = safe_windows(&v, &[]);
        assert!(!result.to_string().contains("SECRET"));
        assert_eq!(result["effective_dns"].as_array().unwrap().len(), 1);
        assert_eq!(
            result["effective_dns"][0]["servers"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(result["routes"].as_array().unwrap().len(), 1);
        let mac = mac_dns("resolver #1\n domain   : SECRET.corp\n nameserver[0] : 10.0.0.1\nresolver #2\n domain   : cloudcode-pa.googleapis.com\n nameserver[0] : 127.0.0.1\n port     : 53\n search domain[0] : SECRET.corp");
        assert!(!mac.to_string().contains("SECRET"));
        assert_eq!(mac.as_array().unwrap().len(), 1);
        assert_eq!(mac[0]["namespace"], "cloudcode-pa.googleapis.com");
        assert_eq!(mac[0]["port"], 53);
        assert_eq!(
            mac_route(" gateway: 192.168.0.1\n interface: en0\n hostname: SECRET")["interface"],
            "en0"
        );
    }

    #[test]
    fn proxy_environment_detects_dead_loopback_proxies_without_leaking_external_urls() {
        let env_vars = vec![
            ("HTTPS_PROXY", "http://127.0.0.1:53129".to_owned()),
            (
                "HTTP_PROXY",
                "http://SECRET_USER:SECRET_PASS@SECRET_HOST.corp:8080".to_owned(),
            ),
        ];
        let (report, dead) = summarize_proxy_environment(
            &env_vars,
            Some("http://localhost:8585"),
            Some((
                true,
                Some("http=127.0.0.1:7890;https=127.0.0.1:7890".into()),
            )),
            |port| port == 7890,
        );
        let text = report.to_string();
        for secret in ["SECRET_USER", "SECRET_PASS", "SECRET_HOST"] {
            assert!(!text.contains(secret), "leaked {secret} in {text}");
        }
        assert_eq!(report["dead_local_proxy_detected"], true);
        assert_eq!(report["env_proxies"][0]["loopback"], true);
        assert_eq!(report["env_proxies"][0]["loopback_port"], 53129);
        assert_eq!(report["env_proxies"][0]["tcp_reachable"], false);
        assert_eq!(report["env_proxies"][1]["loopback"], false);
        assert_eq!(report["cloud_code_url"]["kind"], "loopback");
        assert_eq!(report["cloud_code_url"]["tcp_reachable"], false);
        assert_eq!(report["system_proxy"]["enabled"], true);
        assert_eq!(report["system_proxy"]["targets"][0]["tcp_reachable"], true);
        assert_eq!(
            dead,
            vec![
                "HTTPS_PROXY=127.0.0.1:53129",
                "CLOUD_CODE_URL=127.0.0.1:8585"
            ]
        );
    }
}
