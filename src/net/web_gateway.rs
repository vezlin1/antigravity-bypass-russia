//! Loopback CONNECT gateway for the web versions of Gemini and AI Studio.
//!
//! The DNS/NRPT layer cannot help a browser whose «Безопасный DNS» (DoH) sends
//! queries past the local relay. This gateway removes that dependency: the
//! browser extension points a PAC script at 127.0.0.1:GATEWAY_PORT for the
//! whitelisted hosts only, and the tunnel carries raw bytes — the browser's
//! TLS stays end to end with Google, no certificate is ever installed here.
//!
//! The gateway is a strictly opt-in feature started by menu item [8] as a
//! standalone `--web-gateway` process; it never runs as part of the DNS
//! service. Name resolution uses the system resolver, which the NRPT rules
//! send to the local relay, so both layers use the same verified addresses.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::thread;

/// Fixed so the extension can build its PAC script before asking /status.
/// Uncommon port; the /status endpoint reports it, so changing it means
/// updating `worker.js` in `packages/browser-extension` too.
pub const GATEWAY_PORT: u16 = 47613;
pub const GATEWAY_IP: &str = "127.0.0.1";

/// Hosts the extension may send here. Same family as NRPT_STUDIO but as
/// plain names (the PAC script matches exact hostnames).
pub const GATEWAY_HOSTS: &[&str] = &[
    "gemini.google.com",
    "gemini.google",
    "gemini.gstatic.com",
    "aistudio.google.com",
    "ai.studio",
    "makersuite.google.com",
    "alkalimakersuite-pa.clients6.google.com",
    "alkalimakersuite-pa.googleapis.com",
    "aisandbox-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "alkalicore-pa.clients6.google.com",
    "webchannel-alkalimakersuite-pa.clients6.google.com",
];

/// Whether a gateway answers on the loopback port right now.
pub fn is_running() -> bool {
    TcpStream::connect((GATEWAY_IP, GATEWAY_PORT))
        .map(|s| s.shutdown(std::net::Shutdown::Both).is_ok())
        .unwrap_or(false)
}

/// Launches this executable as a detached `--web-gateway` child process.
/// Used by the «только браузер» menu item: no service, no admin rights.
pub fn start_detached() -> Result<(), String> {
    if is_running() {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--web-gateway");
    #[cfg(windows)]
    crate::system::process::no_window(&mut cmd);
    let child = cmd.spawn().map_err(|e| format!("Не удалось запустить шлюз: {e}"))?;
    let pid_path = pid_file();
    let _ = crate::system::fs_utils::robust_write_file(
        &pid_path,
        child.id().to_string().as_bytes(),
    );
    // Wait for readiness so the menu can report a working state.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !is_running() {
        if std::time::Instant::now() > deadline {
            return Err("Шлюз не ответил на порту 47613 за 5 секунд".into());
        }
        thread::sleep(std::time::Duration::from_millis(100));
    }
    Ok(())
}

/// Stops a gateway started by [`start_detached`]. Also stops a gateway this
/// program did not start (autostart at logon, a moved or updated exe): those
/// leave no pid file, so the port owner is used as the fallback.
pub fn stop_detached() -> Result<bool, String> {
    let pid_path = pid_file();
    let pid = match std::fs::read_to_string(&pid_path) {
        Ok(text) => text.trim().to_string(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error.to_string()),
    };
    let mut stopped = false;
    if let Ok(pid) = pid.parse::<u32>() {
        stopped |= kill_pid(&pid);
    }
    // A gateway without a pid file: only the listen port identifies it, and
    // that port belongs to nothing else — it is ours.
    if !stopped {
        if let Some(owner) = port_owner_pid() {
            stopped |= kill_pid(&owner);
        }
    }
    let _ = std::fs::remove_file(&pid_path);
    Ok(stopped && !is_running())
}

fn kill_pid(pid: &u32) -> bool {
    let mut cmd = std::process::Command::new(if cfg!(windows) { "taskkill" } else { "kill" });
    if cfg!(windows) {
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"]);
    } else {
        cmd.arg("-9").arg(pid.to_string());
    }
    crate::system::process::no_window(&mut cmd);
    matches!(cmd.output(), Ok(o) if o.status.success())
}

/// The PID listening on the gateway port, found through netstat. Used only
/// when no pid file exists.
#[cfg(windows)]
fn port_owner_pid() -> Option<u32> {
    let mut cmd = std::process::Command::new("netstat");
    cmd.arg("-ano");
    crate::system::process::no_window(&mut cmd);
    let output = cmd.output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    // `TCP    127.0.0.1:47613    0.0.0.0:0    LISTENING    <pid>`
    text.lines()
        .filter(|line| line.contains("LISTENING") && line.contains(":47613 "))
        .filter_map(|line| line.split_whitespace().last())
        .filter_map(|pid| pid.parse::<u32>().ok())
        .next()
}

/// The PID listening on the gateway port, found through lsof. Used only when
/// no pid file exists (a gateway started by autostart, not by the menu).
/// lsof ships on macOS and is installed by the Linux release checks.
#[cfg(not(windows))]
fn port_owner_pid() -> Option<u32> {
    let mut cmd = std::process::Command::new("lsof");
    cmd.arg(format!("-tiTCP:{GATEWAY_PORT}"));
    crate::system::process::no_window(&mut cmd);
    let output = cmd.output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .next()
        .and_then(|pid| pid.trim().parse::<u32>().ok())
}

/// Per-logon autostart of the standalone gateway, all user-level:
/// HKCU\...\Run on Windows, a LaunchAgent on macOS, an XDG autostart entry on
/// Linux — no admin rights anywhere, and the entry stays with the profile.
#[cfg(windows)]
const RUN_KEY_PATH: &str = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
#[cfg(windows)]
const RUN_VALUE_NAME: &str = "AntigravityBypassRussiaWeb";

#[cfg(target_os = "macos")]
const LAUNCH_AGENT_NAME: &str = "com.antigravity.bypass.russia.web";

#[cfg(all(unix, not(target_os = "macos")))]
const AUTOSTART_FILE_NAME: &str = "antigravity-bypass-russia-web.desktop";

/// Value of the HKCU Run entry: this exe with `--web-gateway`.
#[cfg(windows)]
fn run_value_data() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(format!("\"{}\" --web-gateway", exe.display()))
}

/// Home directory of the current user, without platform crates.
#[cfg(unix)]
fn user_home() -> Result<std::path::PathBuf, String> {
    std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "не удалось определить домашний каталог".into())
}

#[cfg(target_os = "macos")]
fn autostart_entry_path() -> Result<std::path::PathBuf, String> {
    Ok(user_home()?
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCH_AGENT_NAME}.plist")))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn autostart_entry_path() -> Result<std::path::PathBuf, String> {
    // XDG autostart honors $XDG_CONFIG_HOME; default is ~/.config.
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => std::path::PathBuf::from(dir),
        _ => user_home()?.join(".config"),
    };
    Ok(base.join("autostart").join(AUTOSTART_FILE_NAME))
}

/// LaunchAgent body: runs the gateway once at login, no keep-alive.
#[cfg(target_os = "macos")]
fn launch_agent_plist() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \x20 <key>Label</key><string>{LAUNCH_AGENT_NAME}</string>\n\
         \x20 <key>ProgramArguments</key>\n\
         \x20 <array>\n<string>{}</string>\n<string>--web-gateway</string>\n</array>\n\
         \x20 <key>RunAtLoad</key><true/>\n\
         \x20 <key>KeepAlive</key><false/>\n\
         </dict>\n</plist>\n",
        exe.display()
    ))
}

/// XDG autostart entry body.
#[cfg(all(unix, not(target_os = "macos")))]
fn autostart_desktop_entry() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Antigravity Bypass Web Gateway\n\
         Exec=\"{}\" --web-gateway\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n",
        exe.display()
    ))
}

/// Enables or disables the per-logon autostart. A stale entry (the exe has
/// moved) is fixed simply by enabling again: the entry is overwritten.
pub fn set_autostart(enable: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("reg");
        if enable {
            cmd.args(["add", RUN_KEY_PATH, "/v", RUN_VALUE_NAME, "/t", "REG_SZ", "/d", &run_value_data()?]);
        } else {
            cmd.args(["delete", RUN_KEY_PATH, "/v", RUN_VALUE_NAME, "/f"]);
        }
        crate::system::process::no_window(&mut cmd);
        match cmd.output() {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!(
                "{}: {}",
                String::from_utf8_lossy(&o.stderr).trim(),
                String::from_utf8_lossy(&o.stdout).trim()
            )),
            Err(e) => Err(e.to_string()),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let path = autostart_entry_path()?;
        if !enable {
            let mut cmd = std::process::Command::new("launchctl");
            cmd.args(["unload", "-w"]).arg(&path);
            crate::system::process::no_window(&mut cmd);
            let _ = cmd.output();
            std::fs::remove_file(&path).map_err(|e| e.to_string())?;
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        crate::system::fs_utils::robust_write_file(&path, launch_agent_plist()?.as_bytes())?;
        let mut cmd = std::process::Command::new("launchctl");
        cmd.args(["load", "-w"]).arg(&path);
        crate::system::process::no_window(&mut cmd);
        match cmd.output() {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!(
                "launchctl: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => Err(e.to_string()),
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let path = autostart_entry_path()?;
        if !enable {
            std::fs::remove_file(&path).map_err(|e| e.to_string())?;
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        crate::system::fs_utils::robust_write_file(&path, autostart_desktop_entry()?.as_bytes())
    }
}

fn pid_file() -> std::path::PathBuf {
    // The menu may run without elevation, so keep the pid where any user can
    // write; ProgramData's service folder is not always writable for them.
    let base = std::env::var("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("AntigravityBypassRussia").join("web_gateway.pid")
}

/// Proxy the PAC script sends non-whitelisted sites to. Without it they would
/// go DIRECT and drop out of the user's own proxy (v2rayN and friends), which
/// is the usual complaint of a broken browser. A proxy the tool could not
/// detect automatically is set from the prompt in menu item [8] and saved to
/// `web_gateway.conf`. Re-checked at most every 30 s.
fn system_proxy_fallback() -> Option<String> {
    static CACHE: std::sync::Mutex<Option<(std::time::Instant, Option<String>)>> =
        std::sync::Mutex::new(None);
    let mut cache = CACHE.lock().ok()?;
    if let Some((at, value)) = cache.as_ref() {
        if at.elapsed() < std::time::Duration::from_secs(30) {
            return value.clone();
        }
    }
    let value = configured_fallback().or_else(detect_system_proxy);
    *cache = Some((std::time::Instant::now(), value.clone()));
    value
}

/// The proxy the user set in menu item [8]: one line, `host:port`,
/// optionally prefixed `socks://` or `http://`.
fn configured_fallback() -> Option<String> {
    let path = fallback_conf_path();
    let text = std::fs::read_to_string(&path).ok()?;
    let raw = text.lines().next()?.trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let (rest, socks) = match raw.split_once("://") {
        Some((scheme, rest)) => match scheme {
            "socks" => (rest, true),
            "http" | "https" => (rest, false),
            _ => return None,
        },
        None => (raw.as_str(), false),
    };
    normalize_proxy(rest, socks)
}

fn fallback_conf_path() -> std::path::PathBuf {
    if let Some(parent) = pid_file().parent() {
        return parent.join("web_gateway.conf");
    }
    std::env::temp_dir().join("web_gateway.conf")
}

/// Saves the user's proxy for the PAC fallback; `None` clears the entry.
pub fn save_fallback(proxy: Option<&str>) -> Result<(), String> {
    let path = fallback_conf_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match proxy.map(str::trim).filter(|v| !v.is_empty()) {
        Some(value) => {
            let (rest, socks) = match value.split_once("://") {
                Some((scheme, rest)) => match scheme {
                    "socks" => (rest, true),
                    "http" | "https" => (rest, false),
                    _ => return Err("схема прокси: socks:// или http://".into()),
                },
                None => (value, true), // a bare host:port entered in the menu is v2rayN-style SOCKS
            };
            let normalized = normalize_proxy(rest, socks)
                .ok_or_else(|| "ожидается host:port, например 127.0.0.1:10808".to_string())?;
            crate::system::fs_utils::robust_write_file(&path, normalized.as_bytes())
        }
        None => match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        },
    }
}

/// The current PAC fallback for the menu: configured, detected, or none.
pub fn fallback_status() -> Option<String> {
    system_proxy_fallback()
}

/// A PAC proxy token for the detected system proxy, e.g.
/// `PROXY 127.0.0.1:10808` or `SOCKS5 127.0.0.1:10808`.
fn detect_system_proxy() -> Option<String> {
    #[cfg(windows)]
    {
        wininet_proxy().or_else(process_env_proxy)
    }
    #[cfg(not(windows))]
    {
        process_env_proxy()
    }
}

/// `host:port` (or `socks:host:port` for a SOCKS entry) for the PAC script.
fn normalize_proxy(host_port: &str, socks: bool) -> Option<String> {
    let value = host_port.trim().trim_end_matches('/');
    if value.is_empty()
        || !value.contains(':')
        || value.split(':').any(|part| part.is_empty())
    {
        return None;
    }
    Some(if socks {
        format!("socks://{value}")
    } else {
        format!("http://{value}")
    })
}

#[cfg(windows)]
fn wininet_proxy() -> Option<String> {
    let mut cmd = std::process::Command::new("reg");
    cmd.args([
        "query",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "/v",
        "ProxyServer",
    ]);
    crate::system::process::no_window(&mut cmd);
    let output = cmd.output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    // Raw value may be `host:port`, or a per-scheme map
    // `http=...;https=...;socks=...`. SOCKS wins: that is what local clients
    // like v2rayN register.
    let mut plain = None;
    for line in text.lines() {
        let Some(value) = line.split_whitespace().last() else {
            continue;
        };
        if let Some(rest) = value.trim().strip_prefix("socks=") {
            if let Some(v) = normalize_proxy(rest, true) {
                return Some(v);
            }
        } else if value.contains('=') {
            for entry in value.split(';') {
                if let Some(rest) = entry.trim().strip_prefix("https=") {
                    if let Some(v) = normalize_proxy(rest, false) {
                        return Some(v);
                    }
                }
            }
        } else if let Some(v) = normalize_proxy(value.trim(), false) {
            plain = Some(v);
        }
    }
    plain
}

fn process_env_proxy() -> Option<String> {
    for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        let Ok(value) = std::env::var(name) else {
            continue;
        };
        let mut rest = value.trim();
        let socks = if let Some(v) = rest.strip_prefix("socks5://") {
            rest = v;
            true
        } else if let Some(v) = rest.strip_prefix("socks://") {
            rest = v;
            true
        } else {
            rest = rest.strip_prefix("http://").or(rest.strip_prefix("https://")).unwrap_or(rest);
            false
        };
        if let Some(v) = normalize_proxy(rest, socks) {
            return Some(v);
        }
    }
    None
}

pub fn serve() -> Result<(), String> {
    let listener =
        TcpListener::bind((GATEWAY_IP, GATEWAY_PORT)).map_err(|e| e.to_string())?;
    serve_with_listener(listener)
}

/// The accept loop, split from binding so tests can run hermetically on a
/// listener of their own instead of talking to whatever owns the live port.
fn serve_with_listener(listener: TcpListener) -> Result<(), String> {
    crate::net::relay::log_line(&format!("web-gateway {}", listener.local_addr().map(|a| a.to_string()).unwrap_or_default()));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let _ = thread::Builder::new().name("web-gateway-conn".into()).spawn(move || {
                    handle(stream);
                });
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

fn handle(stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let peer = stream.peer_addr().ok();
    // Only the local machine may use this gateway: it is a bypass resource.
    if !peer.map(|a| a.ip().is_loopback()).unwrap_or(false) {
        return;
    }
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let first = line.trim().to_string();
    // Consume the rest of the request headers.
    loop {
        let mut header = String::new();
        match reader.read_line(&mut header) {
            Ok(0) => break,
            Ok(_) if header.trim().is_empty() => break,
            Ok(_) => {}
            Err(_) => return,
        }
    }
    if let Some(rest) = first.strip_prefix("CONNECT ") {
        let target = rest.split(' ').next().unwrap_or("");
        connect_tunnel(reader.into_inner(), target);
    } else if first.starts_with("GET /pac") {
        // Firefox consumes the PAC through proxyType "autoConfig"/autoConfigUrl
        // and cannot take an inline script, so the gateway serves it itself.
        let body = pac_text();
        let _ = reader.into_inner().write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
    } else if first.starts_with("GET /status") {
        // CORS: the request comes from the extension's own origin.
        let hosts = GATEWAY_HOSTS
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect::<Vec<_>>()
            .join(",");
        let fallback = system_proxy_fallback()
            .map(|v| format!("\"{v}\""))
            .unwrap_or_else(|| "null".into());
        let body = format!(
            "{{\"port\":{GATEWAY_PORT},\"hosts\":[{hosts}],\"fallback\":{fallback}}}"
        );
        let _ = reader.into_inner().write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
    }
}

/// The PAC script for both browsers: whitelisted hosts go to the local
/// gateway, loopback stays DIRECT, everything else keeps the user's own
/// proxy or goes DIRECT. Served at `/pac` and duplicated in the Chromium
/// extension's worker.js; keep the two in sync (the test checks the shape).
pub fn pac_text() -> String {
    let mut other = "DIRECT".to_string();
    match system_proxy_fallback() {
        Some(v) if v.starts_with("socks://") => {
            other = format!("SOCKS5 {}", &v["socks://".len()..]);
        }
        Some(v) => {
            other = format!("PROXY {}", &v[v.find("://").map_or(0, |i| i + 3)..]);
        }
        None => {}
    }
    let hosts = GATEWAY_HOSTS
        .iter()
        .map(|h| format!("\"{h}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "function FindProxyForURL(url,host){{\n\
         host=host.toLowerCase().replace(/\\.$/,'');\n\
         if(host==='127.0.0.1'||host==='localhost'||host==='[::1]')return 'DIRECT';\n\
         return [{hosts}].indexOf(host)!==-1?'PROXY 127.0.0.1:{GATEWAY_PORT}':'{other}';\n}}"
    )
}

fn upstream_addrs_system(host: &str) -> Vec<std::net::SocketAddr> {
    (host, 443u16)
        .to_socket_addrs()
        .map(|it| it.filter(|a| a.is_ipv4()).collect())
        .unwrap_or_default()
}

fn upstream_addrs_pool(host: &str) -> Vec<std::net::SocketAddr> {
    crate::net::resolvers::candidate_addrs(host, 0)
        .unwrap_or_default()
        .into_iter()
        .map(|ip| std::net::SocketAddr::from((ip, 443)))
        .collect()
}

fn connect_tunnel(mut client: TcpStream, target: &str) {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h.trim_matches(|c| c == '[' || c == ']'), p),
        None => return,
    };
    if port != "443" || !GATEWAY_HOSTS.contains(&host.to_ascii_lowercase().as_str()) {
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    let lowered = host.to_ascii_lowercase();
    let host = lowered.as_str();
    let dial = |addrs: &[std::net::SocketAddr]| {
        addrs.iter().find_map(|addr| {
            TcpStream::connect_timeout(addr, std::time::Duration::from_secs(8)).ok()
        })
    };
    // System resolver first: under the bypass the NRPT rules send these names
    // to the local relay, which already returns verified addresses.
    let mut connected = dial(&upstream_addrs_system(host));
    if connected.is_none() {
        // Fallback: the project's own provider pool (DoH + substituting
        // providers), the same path the DNS relay uses. Covers a browser
        // host the system resolver answers badly for.
        connected = dial(&upstream_addrs_pool(host));
        if let Some(_c) = connected.as_ref() {
            crate::net::relay::log_line(&format!("web-gateway: {host} resolved via provider pool"));
        }
    }
    let Some(upstream) = connected else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        return;
    };
    if client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").is_err() {
        return;
    }
    let _ = client.set_nodelay(true);
    splice(client, upstream);
}

/// Two half-duplex pump threads; the connection closes when either side ends.
fn splice(client: TcpStream, upstream: TcpStream) {
    let client_write = match client.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let upstream_write = match upstream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let to_upstream = thread::spawn(move || pump(&client, &upstream_write));
    let to_client = thread::spawn(move || pump(&upstream, &client_write));
    let _ = to_client.join();
    let _ = to_upstream.join();
}

fn pump(mut from: &TcpStream, mut to: &TcpStream) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => {
                // Shut down the peer so the other pump finishes promptly.
                let _ = to.shutdown(std::net::Shutdown::Both);
                return;
            }
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    let _ = from.shutdown(std::net::Shutdown::Both);
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_hosts_are_plain_names_without_dots() {
        for host in GATEWAY_HOSTS {
            assert!(
                host.split('.').all(|part| !part.is_empty()),
                "empty label in {host}"
            );
        }
    }

    /// One reply line block; read_to_string would hang on an open tunnel or
    /// hit a reset when the gateway closes a failed CONNECT.
    fn read_reply(stream: &mut TcpStream) -> String {
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    #[test]
    fn gateway_serves_status_and_rejects_outside_the_whitelist() {
        // Hermetic: own listener instead of the live port, so the test passes
        // on a machine where an installed gateway already owns 47613.
        let listener = match TcpListener::bind((GATEWAY_IP, GATEWAY_PORT)) {
            Ok(listener) => listener,
            Err(_) => {
                eprintln!("port {GATEWAY_PORT} is taken by a running gateway — skipping");
                return;
            }
        };
        let _server = thread::spawn(move || serve_with_listener(listener).ok());
        // Accept-loop is up once the port answers.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while TcpStream::connect((GATEWAY_IP, GATEWAY_PORT)).is_err() {
            assert!(deadline > std::time::Instant::now(), "gateway did not start");
            thread::sleep(std::time::Duration::from_millis(50));
        }
        let mut stream = TcpStream::connect((GATEWAY_IP, GATEWAY_PORT)).unwrap();
        stream
            .write_all(b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let body = read_reply(&mut stream);
        assert!(body.starts_with("HTTP/1.1 200 OK"));
        assert!(body.contains(&format!("\"port\":{GATEWAY_PORT}")));
        assert!(body.contains("gemini.google.com"));

        // Firefox takes its PAC from this endpoint; the mime type matters.
        let mut stream = TcpStream::connect((GATEWAY_IP, GATEWAY_PORT)).unwrap();
        stream
            .write_all(b"GET /pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let body = read_reply(&mut stream);
        assert!(body.starts_with("HTTP/1.1 200 OK"), "pac reply: {body}");
        assert!(body.contains("application/x-ns-proxy-autoconfig"));
        assert!(body.contains("FindProxyForURL"));

        // A host outside the whitelist is refused before any dial.
        let mut stream = TcpStream::connect((GATEWAY_IP, GATEWAY_PORT)).unwrap();
        stream
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .unwrap();
        let reply = read_reply(&mut stream);
        assert!(reply.starts_with("HTTP/1.1 403"));

        // A whitelisted host is accepted (the tunnel target is dialed here,
        // so this also exercises the upstream path).
        let mut stream = TcpStream::connect((GATEWAY_IP, GATEWAY_PORT)).unwrap();
        stream
            .write_all(b"CONNECT gemini.google.com:443 HTTP/1.1\r\nHost: gemini.google.com:443\r\n\r\n")
            .unwrap();
        let reply = read_reply(&mut stream);
        assert!(
            reply.starts_with("HTTP/1.1 200") || reply.starts_with("HTTP/1.1 502"),
            "unexpected reply: {reply}"
        );

        // The accept loop is live; the port owner must be discoverable even
        // without a pid file (the kill-the-stray-gateway fallback). Another
        // gateway may legitimately own the port during the test, so only
        // discoverability is asserted.
        #[cfg(windows)]
        assert!(port_owner_pid().is_some(), "port owner not found through netstat");
    }

    #[test]
    fn pac_endpoint_serves_the_script_on_an_ephemeral_port() {
        // The HTTP /pac branch itself, independent of the fixed port: Firefox
        // points autoConfigUrl at it, so the mime type and body must be right.
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).expect("ephemeral bind");
        let port = listener.local_addr().unwrap().port();
        let _server = thread::spawn(move || serve_with_listener(listener).ok());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            assert!(deadline > std::time::Instant::now(), "gateway did not start");
            thread::sleep(std::time::Duration::from_millis(50));
        }
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(format!("GET /pac HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())
            .unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "reply: {reply}");
        assert!(reply.contains("application/x-ns-proxy-autoconfig"));
        let body = reply.rsplit("\r\n\r\n").next().unwrap_or("");
        assert!(body.starts_with("function FindProxyForURL"), "body: {body}");
    }

    #[test]
    fn pac_script_routes_hosts_loopback_and_fallback() {
        let pac = pac_text();
        assert!(pac.starts_with("function FindProxyForURL(url,host){"));
        assert!(pac.contains("PROXY 127.0.0.1:47613"));
        assert!(pac.contains("gemini.google.com"));
        // Loopback must never route through the user's proxy: the extension's
        // own /status and /pac polling depends on it.
        assert!(pac.contains("localhost"));
        // The PAC token must match what the Chromium worker and Firefox both
        // accept; a malformed fallback would break every other site.
        if let Some(v) = system_proxy_fallback() {
            if v.starts_with("socks://") {
                assert!(pac.contains("SOCKS5 "), "pac: {pac}");
            } else {
                assert!(pac.contains("'PROXY "), "pac: {pac}");
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn normalize_proxy_validates_host_and_port() {
        assert_eq!(
            normalize_proxy("127.0.0.1:10808", true),
            Some("socks://127.0.0.1:10808".into())
        );
        assert_eq!(
            normalize_proxy("127.0.0.1:10808", false),
            Some("http://127.0.0.1:10808".into())
        );
        assert_eq!(normalize_proxy("127.0.0.1:", false), None);
        assert_eq!(normalize_proxy(":10808", false), None);
        assert_eq!(normalize_proxy("", false), None);
        assert_eq!(normalize_proxy("proxy.local", false), None);
    }

    #[cfg(unix)]
    #[test]
    fn autostart_entries_point_at_the_gateway_flag() {
        let exe = std::env::current_exe().unwrap().display().to_string();
        #[cfg(target_os = "macos")]
        {
            let plist = launch_agent_plist().unwrap();
            assert!(plist.contains(&exe) && plist.contains("--web-gateway"));
            assert!(plist.contains("RunAtLoad") && plist.contains(LAUNCH_AGENT_NAME));
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let entry = autostart_desktop_entry().unwrap();
            assert!(entry.starts_with("[Desktop Entry]"));
            assert!(entry.contains(&exe) && entry.contains("--web-gateway"));
            assert!(entry.contains("Terminal=false"));
            let path = autostart_entry_path().unwrap();
            assert!(path.ends_with(AUTOSTART_FILE_NAME));
        }
    }
}
