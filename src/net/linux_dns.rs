//! Linux resolver ownership and passthrough. Only AI domains use SmartDNS.
// Elsewhere the module is compiled only for its own tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

#[derive(Clone, Serialize, Deserialize)]
enum Backend {
    File {
        original: Vec<u8>,
        applied: Vec<u8>,
    },
    Resolved {
        interface: String,
        domains: Vec<String>,
        default_route: bool,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct Plan {
    servers: Vec<IpAddr>,
    backend: Backend,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let metadata = fs::metadata(path).ok()?;
    Some(FileStamp {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

struct CachedPlan {
    stamp: FileStamp,
    plan: Arc<Plan>,
}

static PLAN_CACHE: Mutex<Option<CachedPlan>> = Mutex::new(None);

fn invalidate_plan_cache() {
    if let Ok(mut guard) = PLAN_CACHE.lock() {
        *guard = None;
    }
}

pub(super) fn state_path() -> std::path::PathBuf {
    super::relay::log_dir().join("linux-dns.json")
}

fn read_plan_at(path: &Path) -> Result<Option<Plan>, String> {
    match fs::read(path) {
        Ok(bytes) => {
            let plan: Plan = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            validate_servers(&plan.servers)?;
            Ok(Some(plan))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn read_plan() -> Result<Option<Plan>, String> {
    read_plan_at(&state_path())
}

fn cached_plan_from(
    cache: &Mutex<Option<CachedPlan>>,
    path: &Path,
    read: impl FnOnce(&Path) -> Result<Option<Plan>, String>,
) -> Result<Option<Arc<Plan>>, String> {
    let Some(stamp) = file_stamp(path) else {
        if let Ok(mut guard) = cache.lock() {
            *guard = None;
        }
        return Ok(None);
    };
    if let Ok(guard) = cache.lock() {
        if let Some(entry) = guard.as_ref() {
            if entry.stamp == stamp {
                return Ok(Some(Arc::clone(&entry.plan)));
            }
        }
    }
    // Capture the stamp before reading so a concurrent update during the read
    // is detected on the next lookup instead of hiding behind a stale entry.
    let before = file_stamp(path);
    let Some(plan) = read(path)? else {
        if let Ok(mut guard) = cache.lock() {
            *guard = None;
        }
        return Ok(None);
    };
    let plan = Arc::new(plan);
    if let Some(stamp) = before {
        if let Ok(mut guard) = cache.lock() {
            *guard = Some(CachedPlan {
                stamp,
                plan: Arc::clone(&plan),
            });
        }
    }
    Ok(Some(plan))
}

fn read_plan_cached() -> Result<Option<Arc<Plan>>, String> {
    cached_plan_from(&PLAN_CACHE, &state_path(), read_plan_at)
}

fn validate_servers_for_ip(servers: &[IpAddr], listen_ip: &str) -> Result<(), String> {
    if servers.is_empty()
        || servers.len() > 16
        || servers.iter().any(|s| {
            let text = s.to_string();
            text == listen_ip
                || text == super::relay::LISTEN_IP
                || s.is_unspecified()
                || s.is_multicast()
        })
    {
        return Err("Не найдены исходные DNS-серверы Linux; настройки сохранены".into());
    }
    Ok(())
}

fn validate_servers(servers: &[IpAddr]) -> Result<(), String> {
    validate_servers_for_ip(servers, &super::relay::listen_ip())
}

fn run(args: &[String]) -> Result<String, String> {
    let out = crate::system::command::output("resolvectl", args).map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "resolvectl: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn values(kind: &str, link: impl ToString) -> Result<Vec<String>, String> {
    let text = run(&[kind.into(), link.to_string()])?;
    let (_, values) = text.split_once(':').ok_or("Неизвестный ответ resolvectl")?;
    Ok(values.split_whitespace().map(String::from).collect())
}

fn set_values(kind: &str, link: impl ToString, values: &[String]) -> Result<(), String> {
    let mut args = vec![kind.into(), link.to_string()];
    if values.is_empty() {
        args.push(String::new());
    } else {
        args.extend_from_slice(values);
    }
    run(&args).map(|_| ())
}

fn routed_domains(original: &[String], default_route: bool) -> Vec<String> {
    let mut domains = original.to_vec();
    // Adding a route-only suffix makes resolved's automatic DefaultRoute false.
    // Preserve the original default path explicitly; ordinary queries are then
    // passed through to the saved DNS servers. Rollback removes this domain.
    if default_route && !domains.iter().any(|domain| domain == "~.") {
        domains.push("~.".into());
    }
    for name in super::provider::nrpt_domains() {
        let name = format!("~{}", name.trim_start_matches('.'));
        if !domains.contains(&name) {
            domains.push(name);
        }
    }
    domains
}

pub fn is_target(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    super::provider::nrpt_domains().iter().any(|domain| {
        let suffix = domain.trim_start_matches('.');
        name == suffix || (domain.starts_with('.') && name.ends_with(&format!(".{suffix}")))
    })
}

fn file_plan(original: &[u8]) -> Result<Plan, String> {
    file_plan_for_ip(original, &super::relay::listen_ip())
}

fn file_plan_for_ip(original: &[u8], listen_ip: &str) -> Result<Plan, String> {
    let text = std::str::from_utf8(original).map_err(|_| "resolv.conf не является UTF-8")?;
    let mut servers = Vec::new();
    let mut applied = format!("# ANTIGRAVITY-BYPASS-RUSSIA\nnameserver {}\n", listen_ip);
    for line in text.split_inclusive('\n') {
        let fields: Vec<_> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if fields.first() == Some(&"nameserver") {
            let server: IpAddr = fields
                .get(1)
                .ok_or("Пустой nameserver")?
                .parse()
                .map_err(|_| "Некорректный nameserver")?;
            if !servers.contains(&server) {
                servers.push(server);
            }
        } else {
            applied.push_str(line);
        }
    }
    validate_servers_for_ip(&servers, listen_ip)?;
    Ok(Plan {
        servers,
        backend: Backend::File {
            original: original.to_vec(),
            applied: applied.into_bytes(),
        },
    })
}

fn symlink_target_is_resolved(target: &Path) -> bool {
    let normalized = target.to_string_lossy().replace('\\', "/");
    normalized.starts_with("/run/systemd/resolve/")
        || normalized.starts_with("../run/systemd/resolve/")
        || normalized.starts_with("/var/run/systemd/resolve/")
        || normalized.starts_with("../var/run/systemd/resolve/")
        || normalized == "/usr/lib/systemd/resolv.conf"
        || normalized == "../usr/lib/systemd/resolv.conf"
        || normalized == "/lib/systemd/resolv.conf"
        || normalized == "../lib/systemd/resolv.conf"
}

fn resolv_conf_nameservers(content: &[u8]) -> Vec<IpAddr> {
    let Ok(text) = std::str::from_utf8(content) else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('#').next().unwrap_or("").split_whitespace();
        if fields.next() == Some("nameserver") {
            if let Some(ip) = fields.next().and_then(|s| s.parse::<IpAddr>().ok()) {
                if !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
        }
    }
    servers
}

fn resolv_status_is_foreign(status_output: &str) -> bool {
    status_output.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("resolv.conf mode:") && lower.contains("foreign")
    })
}

/// Returns true only when `/etc/resolv.conf` actually routes system DNS through
/// `systemd-resolved` (managed symlink to `/run/systemd/resolve/*` or stub
/// `nameserver 127.0.0.53`), avoiding `resolv.conf mode: foreign` (#73).
fn uses_systemd_resolved(
    symlink_target: Option<&Path>,
    canonical_target: Option<&Path>,
    content: Option<&[u8]>,
    global_status: Option<&str>,
) -> bool {
    let managed_symlink = symlink_target.is_some_and(symlink_target_is_resolved)
        || canonical_target.is_some_and(symlink_target_is_resolved);
    let stub = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53));
    let points_to_stub = content.is_some_and(|bytes| {
        let servers = resolv_conf_nameservers(bytes);
        !servers.is_empty() && servers.iter().all(|ip| *ip == stub)
    });
    if global_status.is_some_and(resolv_status_is_foreign) {
        return points_to_stub;
    }
    managed_symlink || points_to_stub
}

fn resolv_conf_uses_resolved(path: &Path) -> bool {
    let symlink_target = fs::read_link(path).ok();
    let canonical_target = symlink_target
        .as_ref()
        .and_then(|_| fs::canonicalize(path).ok());
    let content = fs::read(path).ok();
    let global_status = run(&["status".into()]).ok();
    uses_systemd_resolved(
        symlink_target.as_deref(),
        canonical_target.as_deref(),
        content.as_deref(),
        global_status.as_deref(),
    )
}

fn refresh_file_plan_if_original(
    plan: &Plan,
    resolv_path: &Path,
    listen_ip: &str,
) -> Result<Option<Plan>, String> {
    let Backend::File { original, applied } = &plan.backend else {
        return Ok(None);
    };
    let current = fs::read(resolv_path).map_err(|e| e.to_string())?;
    if &current != original {
        return Ok(None);
    }
    let fresh = file_plan_for_ip(original, listen_ip)?;
    let Backend::File {
        applied: new_applied,
        ..
    } = &fresh.backend
    else {
        return Ok(None);
    };
    Ok((new_applied != applied).then_some(fresh))
}

pub fn prepare(if_index: u32) -> Result<(), String> {
    if let Some(plan) = read_plan()? {
        validate_current(&plan)?;
        if let Some(refreshed) = refresh_file_plan_if_original(
            &plan,
            Path::new("/etc/resolv.conf"),
            &super::relay::listen_ip(),
        )? {
            crate::system::fs_utils::robust_write_file(
                &state_path(),
                &serde_json::to_vec(&refreshed).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            invalidate_plan_cache();
        }
        return Ok(());
    }
    let path = Path::new("/etc/resolv.conf");
    let plan = if if_index > 0
        && run(&["status".into(), if_index.to_string()]).is_ok()
        && resolv_conf_uses_resolved(path)
    {
        let servers = values("dns", if_index)?
            .iter()
            .map(|s| {
                s.parse::<IpAddr>()
                    .map_err(|_| "Неподдерживаемый формат DNS resolvectl".to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        validate_servers(&servers)?;
        let default_route = match values("default-route", if_index)?.as_slice() {
            [value] if value == "yes" => true,
            [value] if value == "no" => false,
            _ => {
                return Err(
                    "Неизвестная настройка default-route systemd-resolved; DNS сохранён".into(),
                )
            }
        };
        Plan {
            servers,
            backend: Backend::Resolved {
                // Interface indices can change at boot or after a reconnect.
                interface: interface_name(if_index)?,
                domains: values("domain", if_index)?,
                default_route,
            },
        }
    } else {
        if fs::symlink_metadata(path)
            .map_err(|e| e.to_string())?
            .file_type()
            .is_symlink()
        {
            return Err("resolv.conf управляется другой службой, а systemd-resolved недоступен; настройки DNS сохранены".into());
        }
        file_plan(&fs::read(path).map_err(|e| e.to_string())?)?
    };
    crate::system::fs_utils::robust_write_file(
        &state_path(),
        &serde_json::to_vec(&plan).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    invalidate_plan_cache();
    Ok(())
}

fn interface_name(index: u32) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        if !unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
            return unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
                .to_str()
                .map(str::to_owned)
                .map_err(|_| "Некорректное имя интерфейса".into());
        }
    }
    let _ = index;
    Err("Сетевой интерфейс уже изменился; повторите настройку".into())
}

fn interface_index(interface: &str) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let name = std::ffi::CString::new(interface).ok()?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        return (index > 0).then_some(index);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = interface;
        None
    }
}

fn original_dns(plan: &Plan) -> Vec<String> {
    plan.servers.iter().map(ToString::to_string).collect()
}

fn validate_current(plan: &Plan) -> Result<(), String> {
    match &plan.backend {
        Backend::File { original, applied } => {
            let current = fs::read("/etc/resolv.conf").map_err(|e| e.to_string())?;
            if &current != original && &current != applied {
                return Err(
                    "resolv.conf изменён другой программой; файл и резервная копия сохранены"
                        .into(),
                );
            }
        }
        Backend::Resolved {
            interface,
            domains,
            default_route,
        } => {
            let dns = values("dns", interface)?;
            let current_domains = values("domain", interface)?;
            let is_own_dns = dns.len() == 1 && super::relay::is_relay_listen_ip(&dns[0]);
            if (dns != original_dns(plan) && !is_own_dns)
                || (current_domains != *domains
                    && current_domains != routed_domains(domains, *default_route))
            {
                return Err("DNS интерфейса изменён другой программой; настройки и резервная копия сохранены".into());
            }
        }
    }
    Ok(())
}

pub fn apply() -> Result<(), String> {
    let Some(plan) = read_plan()? else {
        return Ok(());
    };
    validate_current(&plan)?;
    match &plan.backend {
        Backend::File { original, applied } => {
            let before = fs::read("/etc/resolv.conf").map_err(|e| e.to_string())?;
            if &before == applied
                && !crate::system::journal::verify_recorded_file(Path::new("/etc/resolv.conf"))?
            {
                return Err("Нет подтверждённой резервной копии resolv.conf".into());
            }
            if &before == original {
                crate::system::journal::apply(
                    Path::new("/etc/resolv.conf"),
                    Some(original),
                    applied,
                    "linux-dns",
                )?;
            }
            Ok(())
        }
        Backend::Resolved {
            interface,
            domains,
            default_route,
        } => {
            set_values("dns", interface, &[super::relay::listen_ip()])?;
            if let Err(error) = set_values(
                "domain",
                interface,
                &routed_domains(domains, *default_route),
            ) {
                let restore = set_values("dns", interface, &original_dns(&plan));
                return Err(format!("{error}; восстановление DNS: {restore:?}"));
            }
            Ok(())
        }
    }
}

pub fn remove() -> Result<(), String> {
    let Some(plan) = read_plan()? else {
        return Ok(());
    };
    validate_current(&plan)?;
    match &plan.backend {
        Backend::File { original, .. } => {
            crate::system::journal::restore(Path::new("/etc/resolv.conf"))?;
            if fs::read("/etc/resolv.conf").map_err(|e| e.to_string())? != *original {
                return Err(
                    "Не восстановлен исходный resolv.conf; служба оставлена включённой".into(),
                );
            }
        }
        Backend::Resolved {
            interface, domains, ..
        } => {
            set_values("domain", interface, domains)?;
            set_values("dns", interface, &original_dns(&plan))?;
        }
    }
    fs::remove_file(state_path()).map_err(|e| e.to_string())?;
    invalidate_plan_cache();
    Ok(())
}

/// Preserve ordinary DNS, including private names and AAAA/SVCB queries.
pub fn passthrough(query: &[u8]) -> Option<Vec<u8>> {
    let plan = read_plan_cached().ok()??;
    for server in &plan.servers {
        let address = match server {
            IpAddr::V6(ip) if ip.is_unicast_link_local() => {
                let Backend::Resolved { interface, .. } = &plan.backend else {
                    continue;
                };
                let Some(scope) = interface_index(interface) else {
                    continue;
                };
                SocketAddr::V6(std::net::SocketAddrV6::new(*ip, 53, 0, scope))
            }
            _ => SocketAddr::new(*server, 53),
        };
        if let Some(reply) = forward(query, address) {
            return Some(reply);
        }
    }
    None
}

fn forward(query: &[u8], server: SocketAddr) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .ok()?;
    socket.connect(server).ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(800)))
        .ok()?;
    socket
        .set_write_timeout(Some(Duration::from_millis(800)))
        .ok()?;
    socket.send(query).ok()?;
    let mut bytes = vec![0; 65535];
    let n = socket.recv(&mut bytes).ok()?;
    bytes.truncate(n);
    if !super::client::response_matches(query, &bytes) {
        return None;
    }
    if bytes[2] & 2 != 0 {
        use std::io::{Read, Write};
        let mut stream =
            std::net::TcpStream::connect_timeout(&server, Duration::from_millis(800)).ok()?;
        stream
            .set_read_timeout(Some(Duration::from_millis(800)))
            .ok()?;
        stream
            .set_write_timeout(Some(Duration::from_millis(800)))
            .ok()?;
        stream
            .write_all(&u16::try_from(query.len()).ok()?.to_be_bytes())
            .ok()?;
        stream.write_all(query).ok()?;
        let mut length = [0; 2];
        stream.read_exact(&mut length).ok()?;
        bytes.resize(u16::from_be_bytes(length) as usize, 0);
        stream.read_exact(&mut bytes).ok()?;
    }
    super::client::response_matches(query, &bytes).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolver_plan_keeps_search_and_options_and_rejects_loops() {
        let original = b"# custom DNS\nsearch corp.test\nnameserver 192.0.2.1\nnameserver 2001:db8::53\noptions ndots:2\n";
        let plan = file_plan(original).unwrap();
        assert_eq!(plan.servers.len(), 2);
        let Backend::File {
            original: saved,
            applied,
        } = plan.backend
        else {
            panic!()
        };
        assert_eq!(saved, original);
        let text = String::from_utf8(applied).unwrap();
        assert!(text.contains("search corp.test\n") && text.contains("options ndots:2\n"));
        assert_eq!(text.matches("nameserver ").count(), 1);
        assert!(
            file_plan(format!("nameserver {}\n", super::super::relay::LISTEN_IP).as_bytes())
                .is_err()
        );
        assert!(file_plan(b"options ndots:2\n").is_err());
    }
    #[test]
    fn browser_subdomains_and_cli_eligibility_use_smartdns_but_other_names_do_not() {
        for host in [
            "aicode.googleapis.com",
            "gemini.google.com",
            "api.aistudio.google.com",
            "GEMINI.GOOGLE.COM.",
        ] {
            assert!(is_target(host), "{host}");
        }
        for host in [
            "corp.test",
            "oauth2.googleapis.com",
            "fakegemini.google.com",
            "gemini.google.com.attacker.test",
        ] {
            assert!(!is_target(host), "{host}");
        }
        let domains = routed_domains(&["corp.test".into()], true);
        assert!(
            domains.contains(&"corp.test".into())
                && domains.contains(&"~aicode.googleapis.com".into())
        );
        assert!(domains.contains(&"~.".into()));
        assert!(!routed_domains(&["corp.test".into()], false).contains(&"~.".into()));
        assert_eq!(routed_domains(&domains, true), domains);
    }
    #[test]
    fn passthrough_keeps_non_ai_aaaa_answers_unchanged() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut query = super::super::client::build_query("corp.test", 42);
        let len = query.len();
        query[len - 4..len - 2].copy_from_slice(&28u16.to_be_bytes());
        let expected = super::super::client::nodata_response(&query);
        let reply = expected.clone();
        let task = std::thread::spawn(move || {
            let mut packet = [0; 512];
            let (_, peer) = server.recv_from(&mut packet).unwrap();
            server.send_to(&reply, peer).unwrap();
        });
        assert_eq!(forward(&query, addr).unwrap(), expected);
        task.join().unwrap();
    }

    #[test]
    fn resolved_detection_rejects_foreign_resolv_conf_and_accepts_stub_or_symlink() {
        let foreign_status = "Global\n  resolv.conf mode: foreign\n";
        let stub_status = "Global\n  resolv.conf mode: stub\n";

        // Issue #73: systemd-resolved runs in foreign mode while /etc/resolv.conf
        // points directly to a router/corporate DNS instead of 127.0.0.53.
        assert!(!uses_systemd_resolved(
            None,
            None,
            Some(b"nameserver 172.25.2.1\n"),
            Some(foreign_status),
        ));
        assert!(!uses_systemd_resolved(
            None,
            None,
            Some(b"nameserver 172.25.2.1\n"),
            None,
        ));
        // Mixed stub + external DNS must fall back to Backend::File so external queries
        // are not dropped or left uncaptured.
        assert!(!uses_systemd_resolved(
            None,
            None,
            Some(b"nameserver 127.0.0.53\nnameserver 172.25.2.1\n"),
            Some(foreign_status),
        ));
        // Foreign symlink (e.g., NetworkManager) pointing to non-stub server.
        assert!(!uses_systemd_resolved(
            Some(Path::new("/run/NetworkManager/resolv.conf")),
            Some(Path::new("/run/NetworkManager/resolv.conf")),
            Some(b"nameserver 192.168.1.1\n"),
            Some(foreign_status),
        ));
        // Managed systemd-resolved symlinks (relative and absolute, stub and uplink).
        for target in [
            "../run/systemd/resolve/stub-resolv.conf",
            "/run/systemd/resolve/stub-resolv.conf",
            "/run/systemd/resolve/resolv.conf",
            "/var/run/systemd/resolve/stub-resolv.conf",
            "/usr/lib/systemd/resolv.conf",
        ] {
            assert!(
                uses_systemd_resolved(
                    Some(Path::new(target)),
                    None,
                    Some(b"nameserver 192.168.1.1\n"),
                    Some(stub_status),
                ),
                "{target}"
            );
        }
        // Static /etc/resolv.conf pointing exclusively to systemd-resolved's stub 127.0.0.53.
        assert!(uses_systemd_resolved(
            None,
            None,
            Some(b"# stub\nnameserver 127.0.0.53\n"),
            Some(foreign_status),
        ));
    }

    #[test]
    fn passthrough_plan_cache_reuses_parsed_plan_until_file_changes_or_disappears() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("linux-dns.json");
        let plan_a = file_plan(b"nameserver 192.0.2.1\n").unwrap();
        let plan_b = file_plan(b"nameserver 192.0.2.1\nnameserver 192.0.2.2\n").unwrap();
        fs::write(&path, serde_json::to_vec(&plan_a).unwrap()).unwrap();

        let cache = Mutex::new(None);
        let reads = std::cell::Cell::new(0usize);
        let load = || {
            cached_plan_from(&cache, &path, |p| {
                reads.set(reads.get() + 1);
                read_plan_at(p)
            })
            .unwrap()
        };

        let first = load().unwrap();
        let second = load().unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(reads.get(), 1);
        assert_eq!(first.servers, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);

        // Changing file length invalidates the cached plan and reloads from disk.
        fs::write(&path, serde_json::to_vec(&plan_b).unwrap()).unwrap();
        let third = load().unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
        assert_eq!(reads.get(), 2);
        assert_eq!(third.servers.len(), 2);

        let fourth = load().unwrap();
        assert!(Arc::ptr_eq(&third, &fourth));
        assert_eq!(reads.get(), 2);

        // Removing the state file clears the cache and returns None.
        fs::remove_file(&path).unwrap();
        assert!(load().is_none());
        assert_eq!(reads.get(), 2);
    }

    #[test]
    fn file_plan_refreshes_when_resolv_conf_matches_original_and_listen_ip_changes() {
        let dir = tempfile::tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let original = b"nameserver 192.0.2.1\n";
        fs::write(&resolv, original).unwrap();

        let old_plan = file_plan_for_ip(original, "127.0.0.55").unwrap();
        // Same listen IP -> no rewrite needed.
        assert!(
            refresh_file_plan_if_original(&old_plan, &resolv, "127.0.0.55")
                .unwrap()
                .is_none()
        );

        // Pool switched to 127.0.0.56 while /etc/resolv.conf still equals original -> refresh plan.
        let refreshed = refresh_file_plan_if_original(&old_plan, &resolv, "127.0.0.56")
            .unwrap()
            .expect("plan should refresh when listen_ip changes");
        let Backend::File {
            original: saved_orig,
            applied,
        } = refreshed.backend
        else {
            panic!("expected Backend::File");
        };
        assert_eq!(saved_orig, original);
        assert!(String::from_utf8(applied)
            .unwrap()
            .contains("nameserver 127.0.0.56\n"));

        // If /etc/resolv.conf is already in applied state (not original), do not overwrite plan.
        let Backend::File { applied, .. } = &old_plan.backend else {
            panic!();
        };
        fs::write(&resolv, applied).unwrap();
        assert!(
            refresh_file_plan_if_original(&old_plan, &resolv, "127.0.0.56")
                .unwrap()
                .is_none()
        );
    }
}
