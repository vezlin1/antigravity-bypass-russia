pub mod client;
pub mod compatibility;
pub mod config;
pub mod dns_https;
pub mod doh;
pub mod egress;
pub mod health;
pub mod hosts;
#[cfg(any(target_os = "linux", test))]
pub mod linux_dns;
pub mod nrpt;
pub mod provider;
pub mod rank;
pub mod relay;
mod relay_update;
pub mod resolver_pool;
pub mod resolvers;
pub mod route_health;
pub mod routes;
pub mod socket;
#[cfg(any(target_os = "macos", test))]
pub mod split_dns;
#[cfg(windows)]
pub mod web_gateway;
#[cfg(windows)]
mod web_rules;
#[cfg(windows)]
pub mod windows_connect;

pub use relay::{detach_console, log_fatal, run as run_dns_relay};

#[cfg(any(target_os = "macos", test))]
use provider::nrpt_domains;
#[cfg(any(windows, target_os = "macos", test))]
use provider::NRPT_STUDIO;
#[cfg(windows)]
use provider::NRPT_TAG;
use provider::{NRPT_AGENT, PRIMARY_CLOUD_CODE, SUBSTITUTION_CANARIES};
use relay::{LISTEN_IP, LISTEN_PORT};
#[cfg(windows)]
use routes::remove_static_routes;
use routes::RoutePolicy;
use std::thread;
use std::time::Duration;

#[cfg(any(windows, target_os = "macos", test))]
fn assemble_nameservers_for(
    listen_ip: &str,
    via_relay: bool,
    substituters: &[&str],
    fallback: &[&str],
) -> String {
    let servers = if substituters.is_empty() {
        fallback
    } else {
        substituters
    };
    via_relay
        .then_some(listen_ip)
        .into_iter()
        .chain(servers.iter().copied())
        .collect::<Vec<_>>()
        .join(";")
}

#[cfg(test)]
fn assemble_nameservers(via_relay: bool, substituters: &[&str], fallback: &[&str]) -> String {
    let active_ip = relay::listen_ip();
    assemble_nameservers_for(&active_ip, via_relay, substituters, fallback)
}

#[cfg(any(windows, target_os = "macos", test))]
fn assemble_dns_rules_for(
    listen_ip: &str,
    agent_rules: &[(String, Vec<&str>)],
    studio_servers: &[&str],
    udp_fallback: &[&str],
    via_relay: bool,
    use_split_dns: bool,
) -> Vec<(String, String)> {
    let namespace = |name: &str| {
        if use_split_dns {
            name.trim_start_matches('.').to_ascii_lowercase()
        } else {
            name.to_string()
        }
    };
    // Agent probes are specific to each host. Keep their results when Studio
    // also covers that domain; macOS maps exact and suffix names to one file.
    let mut rules: Vec<_> = agent_rules
        .iter()
        .map(|(name, servers)| {
            (
                namespace(name),
                assemble_nameservers_for(listen_ip, via_relay, servers, udp_fallback),
            )
        })
        .collect();
    for name in NRPT_STUDIO {
        let name = namespace(name);
        if !rules.iter().any(|(existing, _)| *existing == name) {
            rules.push((
                name,
                assemble_nameservers_for(listen_ip, via_relay, studio_servers, udp_fallback),
            ));
        }
    }
    rules
}

#[cfg(any(windows, test))]
fn assemble_dns_rules(
    agent_rules: &[(String, Vec<&str>)],
    studio_servers: &[&str],
    udp_fallback: &[&str],
    via_relay: bool,
    use_split_dns: bool,
) -> Vec<(String, String)> {
    let active_ip = relay::listen_ip();
    assemble_dns_rules_for(
        &active_ip,
        agent_rules,
        studio_servers,
        udp_fallback,
        via_relay,
        use_split_dns,
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn port_53_message_names_the_owner_when_known() {
        let plain = super::port_53_busy_message(&[]);
        assert!(plain.ends_with("DNS-фильтр)"), "{plain}");
        let named = super::port_53_busy_message(&["AdGuardSvc.exe (PID 4120)".into()]);
        assert!(named.ends_with(": AdGuardSvc.exe (PID 4120)"), "{named}");
        let error = crate::diagnostics::attempt::classify_error("network", &named, None, None);
        assert_eq!(error.reason, "port_53_busy");
    }

    #[test]
    fn network_writers_are_exclusive_and_unlock_without_deleting_the_lock_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("network-update.lock");
        let foreground = super::lock_configuration_file(&path).unwrap();
        // A concurrent process launch on Unix may temporarily retain a duplicate
        // descriptor until exec. Releasing the guard must not wait for that copy.
        let inherited = foreground.0.try_clone().unwrap();
        assert!(super::lock_configuration_file(&path).is_err());
        drop(foreground);
        let background = super::lock_configuration_file(&path).unwrap();
        assert!(super::lock_configuration_file(&path).is_err());
        drop(background);
        drop(inherited);
        assert!(path.exists());
        assert!(super::lock_configuration_file(&path).is_ok());
    }

    #[test]
    fn classic_mode_keeps_external_dns_fallbacks_alongside_the_relay() {
        use super::*;
        let config = config::Config {
            extra_udp: vec![config::UdpProvider {
                name: "my-udp".into(),
                addresses: vec!["192.0.2.53".parse().unwrap(), "192.0.2.54".parse().unwrap()],
            }],
            ..config::Config::default()
        };
        let pool = resolver_pool::from_config(&config).unwrap();
        let fallback = resolvers::configured_udp_v4(&pool);
        let servers: Vec<_> = fallback.iter().map(String::as_str).collect();
        assert_eq!(
            assemble_nameservers(true, &["192.0.2.80"], &servers),
            format!("{LISTEN_IP};192.0.2.80")
        );
        assert_eq!(
            assemble_nameservers(false, &["192.0.2.80"], &servers),
            "192.0.2.80"
        );
        assert_eq!(
            assemble_nameservers(false, &[], &servers),
            "192.0.2.53;192.0.2.54"
        );
        assert_eq!(
            assemble_nameservers(true, &[], &servers),
            format!("{LISTEN_IP};192.0.2.53;192.0.2.54")
        );
    }

    #[test]
    fn default_doh_rules_use_only_the_relay_or_require_agent_hosts_on_windows() {
        use super::*;
        let pool = resolver_pool::from_config(&config::Config::default()).unwrap();
        let fallback = resolvers::configured_udp_v4(&pool);
        assert!(fallback.is_empty());
        let agent_rules: Vec<_> = NRPT_AGENT
            .iter()
            .map(|host| (host.to_string(), vec![]))
            .collect();
        let inventory = nrpt::NrptInventory::default();

        let desired = assemble_dns_rules(&agent_rules, &[], &[], true, false);
        let plan = inventory.plan(&desired);
        assert_eq!(plan.rules, desired);
        assert!(plan.rules.iter().all(|(_, servers)| servers == LISTEN_IP));
        assert!(compatibility_coverage(&plan, &[], false)
            .agent_hosts
            .is_empty());

        let desired = assemble_dns_rules(&agent_rules, &[], &[], false, false);
        let plan = inventory.plan(&desired);
        assert!(plan.rules.is_empty());
        assert_eq!(
            compatibility_coverage(&plan, &[], false).agent_hosts,
            NRPT_AGENT
        );
    }

    #[test]
    fn macos_rules_keep_agent_dns_when_studio_results_differ() {
        use super::*;
        let fallback = ["192.0.2.53"];
        let cases: &[(&[&str], &[&str])] = &[
            (&["45.155.204.190"], &["111.88.96.50", "45.155.204.190"]),
            (
                &["45.155.204.190", "111.88.96.50"],
                &["111.88.96.50", "45.155.204.190"],
            ),
            (&[], &[]),
            (&[], &["111.88.96.50"]),
            (&["45.155.204.190"], &[]),
        ];
        let expected_domains: std::collections::BTreeSet<_> = nrpt_domains()
            .into_iter()
            .map(|name| name.trim_start_matches('.').to_string())
            .collect();
        for (agent_servers, studio_servers) in cases {
            let agent_rules: Vec<_> = NRPT_AGENT
                .iter()
                .map(|name| (name.to_string(), agent_servers.to_vec()))
                .collect();
            let rules = assemble_dns_rules(&agent_rules, studio_servers, &fallback, false, true);
            assert_eq!(rules.len(), expected_domains.len());
            assert_eq!(
                rules
                    .iter()
                    .map(|(name, _)| name.clone())
                    .collect::<std::collections::BTreeSet<_>>(),
                expected_domains
            );
            for host in NRPT_AGENT {
                assert_eq!(
                    rules.iter().find(|(name, _)| name == host).unwrap().1,
                    assemble_nameservers(false, agent_servers, &fallback)
                );
            }
            assert_eq!(
                rules
                    .iter()
                    .find(|(name, _)| name == "aistudio.google.com")
                    .unwrap()
                    .1,
                assemble_nameservers(false, studio_servers, &fallback)
            );
            let dir = tempfile::tempdir().unwrap();
            let resolver_dir = dir.path().join("resolver");
            let prepared = split_dns::prepare(&resolver_dir, &rules).unwrap();
            assert!(!resolver_dir.exists());
            split_dns::apply(&resolver_dir, &prepared).unwrap();
            let content =
                std::fs::read_to_string(resolver_dir.join("generativelanguage.googleapis.com"))
                    .unwrap();
            let servers: Vec<_> = content
                .lines()
                .filter_map(|line| line.strip_prefix("nameserver "))
                .collect();
            assert_eq!(
                servers.join(";"),
                assemble_nameservers(false, agent_servers, &fallback)
            );
            assert!(split_dns::remove(&resolver_dir, &nrpt_domains()).is_empty());
            for domain in &expected_domains {
                assert!(!resolver_dir.join(domain).exists());
            }
        }
    }

    #[test]
    fn windows_rules_keep_exact_and_suffix_namespaces_with_their_dns() {
        use super::*;
        let agent_servers = vec!["45.155.204.190"];
        let studio_servers = ["111.88.96.50", "45.155.204.190"];
        let agent_rules: Vec<_> = NRPT_AGENT
            .iter()
            .map(|name| (name.to_string(), agent_servers.clone()))
            .collect();
        for via_relay in [false, true] {
            let rules = assemble_dns_rules(&agent_rules, &studio_servers, &[], via_relay, false);
            let expected_names: std::collections::BTreeSet<_> =
                nrpt_domains().into_iter().collect();
            assert_eq!(rules.len(), expected_names.len());
            assert_eq!(
                rules
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<std::collections::BTreeSet<_>>(),
                expected_names
            );
            for host in NRPT_AGENT {
                assert_eq!(
                    rules.iter().find(|(name, _)| name == host).unwrap().1,
                    assemble_nameservers(via_relay, &agent_servers, &[])
                );
            }
            assert_eq!(
                rules
                    .iter()
                    .find(|(name, _)| name == ".generativelanguage.googleapis.com")
                    .unwrap()
                    .1,
                assemble_nameservers(via_relay, &studio_servers, &[])
            );
        }
    }

    #[test]
    fn compatibility_requires_covered_agent_hosts_and_reports_suffix_conflicts() {
        use super::*;
        let inventory = nrpt::NrptInventory {
            foreign_rules: vec![nrpt::ForeignRule {
                id: "other-bypass".into(),
                namespaces: vec![
                    "DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM.".into(),
                    ".generativelanguage.googleapis.com".into(),
                    "unrelated.test".into(),
                ],
                nameservers: vec!["192.0.2.53".into()],
                display_name: "Existing DNS".into(),
            }],
            policy_present: false,
        };
        let desired = [
            (
                "daily-cloudcode-pa.googleapis.com".into(),
                "127.0.0.53".into(),
            ),
            (
                "generativelanguage.googleapis.com".into(),
                "127.0.0.53".into(),
            ),
            (
                ".generativelanguage.googleapis.com".into(),
                "127.0.0.53".into(),
            ),
        ];
        let plan = inventory.plan(&desired);
        let coverage = compatibility_coverage(&plan, &[], false);
        // Suffix `.generativelanguage.googleapis.com` covers both the suffix and exact apex.
        assert_eq!(
            coverage.agent_hosts,
            [
                "daily-cloudcode-pa.googleapis.com",
                "generativelanguage.googleapis.com",
            ]
        );
        assert!(!coverage.browser_rules_effective);
        assert!(coverage
            .notes
            .iter()
            .any(|note| note.contains("Existing DNS") && note.contains("192.0.2.53")));
        assert!(coverage
            .notes
            .iter()
            .any(|note| note.contains("не подтверждён")));
        assert!(coverage
            .notes
            .iter()
            .all(|note| !note.contains("unrelated.test")));

        // Broad parent suffix `.googleapis.com` is also reported in preserved notes.
        let parent_inv = nrpt::NrptInventory {
            foreign_rules: vec![nrpt::ForeignRule {
                id: "corp-google".into(),
                namespaces: vec![".googleapis.com".into()],
                nameservers: vec!["192.0.2.99".into()],
                display_name: "Corp Split DNS".into(),
            }],
            policy_present: false,
        };
        let parent_plan = parent_inv.plan(&desired);
        let parent_cov = compatibility_coverage(&parent_plan, &[], false);
        assert!(parent_cov
            .notes
            .iter()
            .any(|note| note.contains("Corp Split DNS") && note.contains(".googleapis.com")));
    }

    #[test]
    fn effective_override_and_domain_policy_require_agent_hosts_fallback() {
        use super::*;
        let desired: Vec<_> = NRPT_AGENT
            .iter()
            .map(|host| (host.to_string(), "127.0.0.53".into()))
            .collect();
        let mut inventory = nrpt::NrptInventory {
            foreign_rules: vec![],
            policy_present: false,
        };
        let plan = inventory.plan(&desired);
        let coverage = compatibility_coverage(
            &plan,
            &[nrpt::EffectiveIssue {
                namespace: "CLOUDCODE-PA.GOOGLEAPIS.COM.".into(),
                reason: "Windows uses another DNS".into(),
            }],
            false,
        );
        assert_eq!(coverage.agent_hosts, ["cloudcode-pa.googleapis.com"]);
        inventory.policy_present = true;
        assert_eq!(
            compatibility_coverage(&inventory.plan(&desired), &[], false).agent_hosts,
            NRPT_AGENT
        );
        let daily_only = compatibility_coverage(&inventory.plan(&desired), &[], true);
        let required: Vec<_> = NRPT_AGENT
            .iter()
            .copied()
            .filter(|host| *host != PRIMARY_CLOUD_CODE)
            .collect();
        assert_eq!(daily_only.agent_hosts, required);
    }

    #[test]
    fn late_foreign_dns_or_hosts_only_mode_preserves_system_doh() {
        use super::*;
        let clean = nrpt::NrptInventory::default();
        let plan = clean.plan(&[("example.test".into(), "127.0.0.53".into())]);
        assert!(may_disable_system_doh(&[&clean, &clean], &plan));
        let policy = nrpt::NrptInventory {
            foreign_rules: vec![],
            policy_present: true,
        };
        assert!(!may_disable_system_doh(&[&clean, &policy], &plan));
        let foreign = nrpt::NrptInventory {
            foreign_rules: vec![nrpt::ForeignRule {
                id: "late-vpn".into(),
                namespaces: vec!["unrelated.test".into()],
                nameservers: vec![],
                display_name: String::new(),
            }],
            policy_present: false,
        };
        assert!(!may_disable_system_doh(&[&clean, &foreign], &plan));
        assert!(!may_disable_system_doh(&[&foreign, &clean], &plan));
        let hosts_only = clean.plan(&[("example.test".into(), String::new())]);
        assert!(!may_disable_system_doh(&[&clean], &hosts_only));

        // Windows DoH policy decision (#81):
        // - Active local NRPT with no foreign rules/policy => Disable system DoH.
        assert_eq!(
            decide_windows_doh_action(&[&clean, &clean], &plan),
            WindowsDohAction::Disable
        );
        // - Active local NRPT with non-overlapping foreign rules => Preserve system DoH.
        assert_eq!(
            decide_windows_doh_action(&[&clean, &foreign], &plan),
            WindowsDohAction::Preserve
        );
        // - Hosts-only (no active local NRPT rules) => Restore prior DoH backup if any.
        assert_eq!(
            decide_windows_doh_action(&[&clean], &hosts_only),
            WindowsDohAction::Restore
        );
    }

    #[test]
    fn hosts_access_denied_recognizes_access_denied_and_sharing_violation() {
        for msg in [
            "Отказано в доступе. (os error 5)",
            "Access is denied. (os error 5)",
            "Permission denied",
            "Процесс не может получить доступ к файлу, так как этот файл занят другим процессом. (os error 32)",
            "The process cannot access the file because it is being used by another process. (os error 32)",
            "ERROR_SHARING_VIOLATION: sharing violation",
        ] {
            assert!(super::is_hosts_access_denied(msg), "{msg}");
        }
        assert!(!super::is_hosts_access_denied("No such file or directory (os error 2)"));
    }
}

pub fn preflight() -> Result<(), String> {
    // Version 2.0 uses physical routes and external DNS fallbacks with VPNs.
    // Do not require a responsive loopback DNS port before configuring them.
    #[cfg(target_os = "macos")]
    split_dns::preflight(std::path::Path::new("/etc/resolver"), &nrpt_domains())?;
    Ok(())
}

pub(super) fn flush_dns_cache() -> Result<(), String> {
    #[cfg(windows)]
    let commands: &[(&str, &[&str])] = &[("ipconfig", &["/flushdns"])];
    #[cfg(target_os = "macos")]
    let commands: &[(&str, &[&str])] = &[
        ("dscacheutil", &["-flushcache"]),
        ("killall", &["-HUP", "mDNSResponder"]),
    ];
    #[cfg(target_os = "linux")]
    let commands: &[(&str, &[&str])] = &[
        ("resolvectl", &["flush-caches"]),
        ("systemd-resolve", &["--flush-caches"]),
    ];
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    let commands: &[(&str, &[&str])] = &[];
    // Linux returns after the first working command and collects nothing.
    #[cfg_attr(target_os = "linux", allow(unused_mut))]
    let mut errors: Vec<String> = Vec::new();
    for (program, args) in commands {
        match crate::system::command::output(program, *args) {
            Ok(out) if out.status.success() => {
                #[cfg(target_os = "linux")]
                return Ok(());
            }
            Ok(out) => {
                #[cfg(not(target_os = "linux"))]
                errors.push(format!("{program}: {}", out.status));
                #[cfg(target_os = "linux")]
                let _ = out;
            }
            Err(error) => {
                #[cfg(not(target_os = "linux"))]
                errors.push(format!("{program}: {error}"));
                #[cfg(target_os = "linux")]
                let _ = error;
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Не удалось обновить кэш DNS: {}",
            errors.join("; ")
        ))
    }
}

pub struct NetworkSetup {
    pub message: String,
    pub local_relay_running: bool,
    pub hosts_fallback: bool,
    /// `hosts` could not be written (e.g. antivirus protection), so setup relies
    /// on NRPT + local DNS relay instead of `hosts` pins.
    pub hosts_write_blocked: bool,
    pub system_routes: bool,
    pub browser_dns_confirmed: bool,
    /// The regular Cloud Code endpoint failed verification; clients must use daily.
    pub primary_skipped: bool,
}

pub enum SetupProgress<'a> {
    /// A new user-visible step begins; the previous one succeeded.
    Stage(SetupStage),
    Working(&'a str),
    Detail(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupStage {
    /// Finding and checking the Google servers.
    Connection,
    /// Starting and checking the background DNS service.
    Service,
    /// Writing the system settings.
    Saving,
}

/// Whether the web versions of Gemini and AI Studio go through the bypass
/// now, and when the service last switched them after a VPN change.
pub fn web_rules_status() -> Option<(bool, Option<u64>)> {
    #[cfg(windows)]
    return web_rules::status();
    #[cfg(not(windows))]
    None
}

/// A plain-language name for a Google server, for on-screen text.
pub fn server_label(host: &str) -> &'static str {
    match host.trim_start_matches('.') {
        provider::PRIMARY_CLOUD_CODE => "основной сервер Antigravity",
        provider::DAILY_CLOUD_CODE => "резервный сервер Antigravity",
        "aicode.googleapis.com" => "сервер проверки доступа",
        "generativelanguage.googleapis.com" => "сервер Gemini",
        _ => "сервер Google",
    }
}

#[cfg(any(windows, test))]
struct CompatibilityCoverage {
    agent_hosts: Vec<String>,
    browser_rules_effective: bool,
    notes: Vec<String>,
}

#[cfg(any(windows, test))]
fn compatibility_coverage(
    plan: &nrpt::CompatibilityPlan,
    issues: &[nrpt::EffectiveIssue],
    skip_primary: bool,
) -> CompatibilityCoverage {
    let normalize = |name: &str| name.trim().trim_end_matches('.').to_ascii_lowercase();
    let unavailable: std::collections::BTreeSet<_> = plan
        .skipped
        .iter()
        .chain(issues.iter().map(|issue| &issue.namespace))
        .map(|name| normalize(name))
        .collect();
    // Exact Agent rules are planned independently of Studio suffixes. A
    // skipped suffix must not invalidate an effective exact Agent rule.
    let agent_hosts: Vec<_> = NRPT_AGENT
        .iter()
        .filter(|host| !skip_primary || **host != PRIMARY_CLOUD_CODE)
        .filter(|host| unavailable.contains(**host))
        .map(|host| (*host).to_string())
        .collect();
    let mut notes = Vec::new();
    if plan.policy_present {
        notes.push("Политика DNS Windows сохранена; локальные правила NRPT не добавлялись".into());
    }
    for rule in &plan.preserved {
        let label = if rule.display_name.trim().is_empty() {
            rule.id.as_str()
        } else {
            rule.display_name.as_str()
        };
        let domains: Vec<_> = rule
            .namespaces
            .iter()
            .filter(|name| {
                unavailable.contains(&normalize(name))
                    || unavailable
                        .iter()
                        .any(|skipped| nrpt::namespace_covers(name, skipped))
            })
            .map(String::as_str)
            .collect();
        if !domains.is_empty() {
            notes.push(format!(
                "Сохранён DNS {}: {} → {}",
                label,
                domains.join(", "),
                if rule.nameservers.is_empty() {
                    "системные DNS".into()
                } else {
                    rule.nameservers.join(", ")
                }
            ));
        }
    }
    let optional: Vec<_> = unavailable
        .iter()
        .filter(|name| !NRPT_AGENT.contains(&name.as_str()))
        .cloned()
        .collect();
    if !optional.is_empty() {
        notes.push(format!(
            "Gemini/AI Studio: используются существующие настройки для {}; обход этих доменов не подтверждён",
            optional.join(", ")
        ));
    }
    for issue in issues {
        notes.push(format!("DNS {}: {}", issue.namespace, issue.reason));
    }
    CompatibilityCoverage {
        agent_hosts,
        browser_rules_effective: optional.is_empty(),
        notes,
    }
}

#[cfg(any(windows, test))]
fn may_disable_system_doh(
    inventories: &[&nrpt::NrptInventory],
    plan: &nrpt::CompatibilityPlan,
) -> bool {
    !plan.rules.is_empty()
        && inventories
            .iter()
            .all(|inventory| inventory.foreign_rules.is_empty() && !inventory.policy_present)
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowsDohAction {
    /// Local NRPT rules are active and no foreign/policy NRPT conflicts exist:
    /// disable Windows auto-DoH so queries cannot bypass the local NRPT relay (#81).
    Disable,
    /// No local NRPT rules are active (e.g. hosts-only fallback): restore any prior backup.
    Restore,
    /// Foreign NRPT rules or Group Policy exist: preserve existing DNS/DoH settings.
    Preserve,
}

#[cfg(any(windows, test))]
fn decide_windows_doh_action(
    inventories: &[&nrpt::NrptInventory],
    plan: &nrpt::CompatibilityPlan,
) -> WindowsDohAction {
    if may_disable_system_doh(inventories, plan) {
        WindowsDohAction::Disable
    } else if plan.rules.is_empty() {
        WindowsDohAction::Restore
    } else {
        WindowsDohAction::Preserve
    }
}

/// Serialize foreground setup and background OS/configuration writers. The DNS
/// request workers deliberately do not take this lock, so existing routes work
/// while replacement candidates are being discovered.
pub(super) struct ConfigurationLock(std::fs::File);

impl Drop for ConfigurationLock {
    fn drop(&mut self) {
        // Close alone can leave flock held by a descriptor inherited during fork.
        // Only this guard owns the critical section; explicitly end it before close.
        let _ = self.0.unlock();
    }
}

pub(super) fn configuration_lock() -> Result<ConfigurationLock, String> {
    try_configuration_lock()?.ok_or_else(configuration_busy)
}

fn try_configuration_lock() -> Result<Option<ConfigurationLock>, String> {
    let dir = relay::log_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    try_lock_configuration_file(&dir.join("network-update.lock"))
}

fn configuration_busy() -> String {
    "Настройки сети уже обновляются другим процессом. Повторите после завершения обновления.".into()
}

#[cfg(test)]
fn lock_configuration_file(path: &std::path::Path) -> Result<ConfigurationLock, String> {
    try_lock_configuration_file(path)?.ok_or_else(configuration_busy)
}

fn try_lock_configuration_file(
    path: &std::path::Path,
) -> Result<Option<ConfigurationLock>, String> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("Блокировка настройки сети: {e}"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(ConfigurationLock(file))),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(error) => Err(format!("Блокировка настройки сети: {error}")),
    }
}

pub fn apply_dns_rules(
    progress: &mut dyn FnMut(SetupProgress<'_>),
) -> Result<NetworkSetup, String> {
    // On Windows and macOS (#60), use RoutePolicy::System honestly instead of
    // binding sockets to VPN `utun*` or relying on no-op physical host routes.
    #[cfg(any(windows, target_os = "macos"))]
    let policy = RoutePolicy::System;
    #[cfg(not(any(windows, target_os = "macos")))]
    let policy = RoutePolicy::Physical;
    apply_dns_rules_with(policy, progress)
}

/// Each probe waits on the network for up to the resolver budget. Run every
/// distinct host at once instead of one after another; a host shared by the
/// Agent rules and the canaries is probed once.
fn substitutions_by_host<'a>(
    names: impl IntoIterator<Item = &'a str>,
    probe: impl Fn(&str) -> Vec<String> + Sync,
) -> std::collections::HashMap<String, Vec<String>> {
    let mut hosts: Vec<&str> = Vec::new();
    for name in names {
        let host = name.trim_start_matches('.');
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    let probe = &probe;
    thread::scope(|scope| {
        let probes: Vec<_> = hosts
            .iter()
            .map(|host| (*host, scope.spawn(move || probe(host))))
            .collect();
        probes
            .into_iter()
            .map(|(host, probe)| (host.to_string(), probe.join().unwrap_or_default()))
            .collect()
    })
}

fn apply_dns_rules_with(
    policy: RoutePolicy,
    progress: &mut dyn FnMut(SetupProgress<'_>),
) -> Result<NetworkSetup, String> {
    use SetupProgress::{Detail, Stage, Working};
    progress(Stage(SetupStage::Connection));
    progress(Working("проверяем настройки сети"));
    preflight()?;
    let _configuration = configuration_lock()?;
    // Reconfigure owned rules in place. Removing the working service/hosts/DNS
    // before discovery left users disconnected whenever all probes failed.

    // Read before changing routes/service; unreadable rules are not evidence
    // that DNS is safe to overwrite. Re-read before applying the final plan.
    #[cfg(windows)]
    let initial_inventory = nrpt::inventory()?;
    let owned_nrpt = nrpt::owned_nrpt_health();
    let old_relay_ip = owned_nrpt
        .relay_ips
        .first()
        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
        .unwrap_or_else(relay::listen_ipv4);
    let old_relay_alive =
        owned_nrpt.non_retired_rule_count > 0 && previous_relay_alive(old_relay_ip);
    let previously_healthy = relay_update::is_previously_healthy(
        owned_nrpt.non_retired_rule_count,
        owned_nrpt.retired_rule_count,
        old_relay_alive,
    );
    let pool = resolver_pool::load()?;
    let udp_ips = resolvers::configured_udp_v4(&pool);
    let mut compatibility_notes = Vec::new();

    // Fast port-53 preflight BEFORE 20-30s route discovery: detects wildcard 0.0.0.0:53
    // conflicts, foreign ag_dns.exe (127.65.71.1, #92/#98), and picks a free loopback IP
    // from 127.0.0.53..=127.0.0.59 when the default IP is held by a foreign specific-IP binder.
    let port53 = preflight_port_53();
    let active_listen_ip = match port53.selected_listen_ip {
        Some(ip) => ip,
        None => return Err(port53.ui_conflict_message()),
    };
    if port53.switched_from_default {
        let note = port53.switched_notice(active_listen_ip);
        relay::log_event(&port53.safe_switched_log(active_listen_ip));
        compatibility_notes.push(note);
    }
    let active_listen_ip_str = active_listen_ip.to_string();

    progress(Working("определяем подключение к интернету"));
    let egress = match policy {
        RoutePolicy::Physical => crate::net::egress::detect(),
        #[cfg(any(windows, target_os = "macos"))]
        RoutePolicy::System => None,
    };
    let if_index = egress.as_ref().map(|e| e.if_index).unwrap_or(0);
    #[cfg(windows)]
    if policy == RoutePolicy::Physical
        && (if_index == 0 || egress.as_ref().is_none_or(|e| e.gateway.is_none()))
    {
        return Err("Не найден физический выход в интернет; проверка через VPN отменена".into());
    }

    progress(Detail("Подбор маршрута · проверяем DNS и TLS/HTTP"));
    progress(Working("готовим проверку"));
    let mut update = None;
    let staged = routes::with_probe_routes(policy, |prepare_routes| {
        // DNS probes and the running relay use the same route policy.
        prepare_routes(&[])?;
        // Give freshly added physical routes time to apply. The system route
        // policy changes no routes here, so it has nothing to wait for.
        #[cfg(windows)]
        if policy == RoutePolicy::Physical {
            thread::sleep(Duration::from_millis(400));
        }
        let discovery = rank::discover_agent(if_index, policy, prepare_routes, progress)?;
        // Every caller switches client endpoints to daily right after this
        // setup, so the regular endpoint is optional wherever that switch
        // covers all discovered clients.
        let skip_primary = rank::check_agent_routes(
            &discovery.ranked,
            &discovery.failures,
            crate::core::endpoint::primary_optional(),
        )?;
        let ranked = discovery.ranked;

        let update = update.insert(relay_update::RelayUpdate::capture()?);
        config::prepare_service()?;
        if if_index > 0 || policy != RoutePolicy::Physical {
            relay::save_if_index(if_index)?;
        }
        relay::save_route_policy(policy)?;
        relay::save_listen_ip(active_listen_ip)?;
        #[cfg(target_os = "linux")]
        linux_dns::prepare(if_index)?;
        relay::save_upstream_config(&udp_ips)?;

        progress(Stage(SetupStage::Service));
        progress(Working("запускаем фоновую службу"));
        let mut browser_missing = Vec::new();
        const RELAY_READY_TIMEOUT: Duration = if cfg!(target_os = "macos") {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(4)
        };
        let startup = update.start().and_then(|()| {
            if !wait_for_ready(RELAY_READY_TIMEOUT, |t| {
                relay_ready_on(active_listen_ip, t)
            }) {
                if foreign_dns_on_port_53_at(active_listen_ip) {
                    let detailed = crate::system::process::udp_port_owners_detailed(
                        active_listen_ip,
                        LISTEN_PORT,
                    );
                    let foreign_127 = probe_foreign_dns_answers(
                        active_listen_ip,
                        Duration::from_millis(350),
                    )
                    .is_some_and(|addrs| has_foreign_ag_dns_answer(&addrs));
                    let summary = Port53Preflight {
                        selected_listen_ip: None,
                        switched_from_default: false,
                        wildcard_conflict: detailed.iter().any(|o| o.bind_addr.is_unspecified()),
                        conflicting_owners: detailed
                            .into_iter()
                            .filter(|o| !o.is_our_service)
                            .collect(),
                        foreign_127_65_71_1_detected: foreign_127,
                    };
                    return Err(summary.ui_conflict_message());
                }
                #[cfg(target_os = "macos")]
                let message = {
                    let mut msg = format!(
                        "DNS-релей не подтвердил готовность за {}с",
                        RELAY_READY_TIMEOUT.as_secs()
                    );
                    if let Some(tail) = crate::system::service::read_stderr_tail(6) {
                        let compact = tail
                            .lines()
                            .map(str::trim)
                            .filter(|line| !line.is_empty())
                            .collect::<Vec<_>>()
                            .join(" | ");
                        if !compact.is_empty() {
                            relay::log_event(&format!("macOS LaunchDaemon stderr: {compact}"));
                            msg.push_str(&format!(" (stderr: {compact})"));
                        }
                    }
                    msg
                };
                #[cfg(not(target_os = "macos"))]
                let message = format!(
                    "DNS-релей не подтвердил готовность за {}с",
                    RELAY_READY_TIMEOUT.as_secs()
                );
                return Err(message);
            }
            // Probe HEALTH_NAME on primary DNS port 53 to distinguish WFP/firewall
            // blocking ag_dns:53 from upstream DoH resolution failure (#76).
            if !relay_dns_health_on(active_listen_ip, Duration::from_millis(800)) {
                if foreign_dns_on_port_53_at(active_listen_ip) {
                    let detailed = crate::system::process::udp_port_owners_detailed(
                        active_listen_ip,
                        LISTEN_PORT,
                    );
                    let foreign_127 = probe_foreign_dns_answers(
                        active_listen_ip,
                        Duration::from_millis(350),
                    )
                    .is_some_and(|addrs| has_foreign_ag_dns_answer(&addrs));
                    let summary = Port53Preflight {
                        selected_listen_ip: None,
                        switched_from_default: false,
                        wildcard_conflict: detailed.iter().any(|o| o.bind_addr.is_unspecified()),
                        conflicting_owners: detailed
                            .into_iter()
                            .filter(|o| !o.is_our_service)
                            .collect(),
                        foreign_127_65_71_1_detected: foreign_127,
                    };
                    return Err(summary.ui_conflict_message());
                }
                return Err(format!(
                    "Локальный UDP-порт 53 службы ({active_listen_ip}:53) заблокирован фаерволом, антивирусом или VPN (WFP) — порт готовности 15353 отвечает, но DNS-пакеты на порт 53 не доходят"
                ));
            }
            let answers = relay_answers(skip_primary, |host| {
                relay_returns_address_on(active_listen_ip, host, Duration::from_secs(5))
            });
            let result = check_relay_answers(&answers, || {
                #[cfg(windows)]
                {
                    matches!(relay::local_dns_available(), Ok(false))
                }
                #[cfg(not(windows))]
                {
                    false
                }
            });
            browser_missing = answers.browser_missing;
            result
        });
        let fallback_supported =
            cfg!(windows) || (cfg!(target_os = "macos") && !udp_ips.is_empty());
        let relay_error =
            relay_update::allow_relay_fallback(startup, previously_healthy, fallback_supported)?;
        config::keep_downgrade_compatible()?;
        Ok((ranked, skip_primary, relay_error, browser_missing))
    })
    .map_err(|error| {
        if let Some(warning) = compatibility::zapret_conflict_warning(&error) {
            format!("{error}. {warning}")
        } else {
            error
        }
    });
    // Keep `update` alive across the entire apply phase (`hosts`, NRPT / split_dns /
    // linux_dns, and `flush_dns_cache`) so any mid-setup failure cleanly rolls back
    // the staged relay update rather than leaving a half-applied state (#87).
    let (ranked, skip_primary, relay_error, browser_missing) =
        relay_update::finish_staging(staged, || match update.take() {
            Some(update) => {
                let result = update.rollback();
                crate::diagnostics::attempt::note_staging_rollback(result.is_ok());
                result
            }
            None => Ok(()),
        })?;

    let prev_hosts_owned = hosts::owned_entries().ok();
    let mut hosts_modified = false;
    #[cfg(windows)]
    let mut nrpt_applied = false;
    #[cfg(windows)]
    let mut doh_disabled_this_run = false;

    struct ApplyOutcome {
        sub_notes: Vec<String>,
        relay_ok: bool,
        hosts_fallback: bool,
        browser_dns_confirmed: bool,
        hosts_write_blocked: bool,
        relay_note: String,
    }

    let apply_phase: Result<ApplyOutcome, String> = (|| {
        if skip_primary {
            compatibility_notes.push(format!(
                "{PRIMARY_CLOUD_CODE}: недоступен из этой сети, клиенты переключаются на daily"
            ));
        }

        let mut sub_notes = Vec::new();
        let mut agent_rules: Vec<_> = NRPT_AGENT
            .iter()
            .map(|name| (name.to_string(), Vec::new()))
            .collect();
        let mut studio_subs: Vec<String> = Vec::new();
        if !udp_ips.is_empty() {
            progress(Working("проверяем запасные серверы адресов"));
            let substitutions = substitutions_by_host(
                agent_rules
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .chain(SUBSTITUTION_CANARIES.iter().copied()),
                |host| resolvers::substituting_addrs(host, if_index),
            );
            for (name, subs) in &mut agent_rules {
                let host = name.trim_start_matches('.');
                *subs = substitutions[host].clone();
                if subs.is_empty() {
                    sub_notes.push(format!("{host}: подмена через прямой UDP не подтверждена"));
                } else {
                    sub_notes.push(format!("{host}: {}", subs.join(", ")));
                }
            }
            for name in SUBSTITUTION_CANARIES {
                let host = name.trim_start_matches('.');
                for s in &substitutions[host] {
                    if !studio_subs.contains(s) {
                        studio_subs.push(s.clone());
                    }
                }
            }
            if studio_subs.is_empty() {
                sub_notes.push("Studio/Gemini: подмена через прямой UDP не подтверждена".into());
            } else {
                sub_notes.push(format!("Studio/Gemini: {}", studio_subs.join(", ")));
            }
        }
        let _ = (&agent_rules, &studio_subs);
        // The background service rewrites these same rules when the VPN is
        // turned on or off (see web_rules).
        #[cfg(windows)]
        let mut followed_rules = web_rules::SavedRules {
            agent: agent_rules.clone(),
            studio: studio_subs.clone(),
            udp_fallback: udp_ips.clone(),
            skip_primary,
            via_relay: false,
            switched_at_ms: None,
        };
        #[cfg(not(target_os = "linux"))]
        let agent_rules: Vec<_> = agent_rules
            .iter()
            .map(|(name, servers)| {
                (
                    name.clone(),
                    servers.iter().map(String::as_str).collect::<Vec<_>>(),
                )
            })
            .collect();
        #[cfg(not(target_os = "linux"))]
        let studio_subs: Vec<_> = studio_subs.iter().map(String::as_str).collect();
        #[cfg(not(target_os = "linux"))]
        let udp_fallback: Vec<_> = udp_ips.iter().map(String::as_str).collect();
        for note in crate::net::rank::format_notes(&ranked) {
            sub_notes.push(note);
        }
        let relay_ok = relay_error.is_none();
        let browser_dns_confirmed = relay_ok && browser_missing.is_empty();
        let relay_note = relay_error.unwrap_or_default();
        if !browser_missing.is_empty() {
            compatibility_notes.push(format!(
                "Gemini/AI Studio: релей не вернул пригодный A-ответ для {}",
                browser_missing.join(", ")
            ));
        }
        if !relay_ok && udp_ips.is_empty() {
            #[cfg(windows)]
            compatibility_notes.push(format!(
                "{relay_note}. Подключение Antigravity проверяется через hosts"
            ));
        }
        if !relay_ok && pool.iter().any(|p| p.kind() == "doh") {
            sub_notes.push(
                "DoH доступен при подборе IP; для текущих DNS-запросов нужна работающая служба"
                    .into(),
            );
        }
        #[cfg(target_os = "macos")]
        let rules = split_dns::prepare(
            std::path::Path::new("/etc/resolver"),
            &assemble_dns_rules_for(
                &active_listen_ip_str,
                &agent_rules,
                &studio_subs,
                &udp_fallback,
                relay_ok,
                true,
            ),
        )?;
        #[cfg(windows)]
        let (inventory, plan) = {
            let rules = assemble_dns_rules_for(
                &active_listen_ip_str,
                &agent_rules,
                &studio_subs,
                &udp_fallback,
                relay_ok,
                false,
            );
            let inventory = nrpt::inventory()?;
            let plan = inventory.plan(&rules);
            let coverage = compatibility_coverage(&plan, &[], skip_primary);
            // Reject a known uncovered Agent before replacing its working pins or
            // removing an old owned NRPT rule during reconciliation.
            compatibility::require_agent_pins(&coverage.agent_hosts, &ranked)?;
            (inventory, plan)
        };
        progress(Stage(SetupStage::Saving));
        #[cfg(not(windows))]
        let (hosts_fallback, hosts_write_blocked) = {
            crate::net::rank::apply_ranked(&ranked, skip_primary, policy)?;
            hosts_modified = true;
            (false, false)
        };
        #[cfg(windows)]
        let deferred_hosts_error: Option<String> = {
            crate::net::rank::save_ranked_without_hosts(&ranked, skip_primary, policy)?;
            match crate::net::rank::apply_ranked_hosts(&ranked) {
                Ok(()) => {
                    hosts_modified = true;
                    None
                }
                Err(hosts_error) => {
                    let required_agents: Vec<&str> = NRPT_AGENT
                        .iter()
                        .copied()
                        .filter(|host| !skip_primary || *host != PRIMARY_CLOUD_CODE)
                        .collect();
                    let access_denied = is_hosts_access_denied(&hosts_error);
                    let no_stale_pins = relay_ok
                        && access_denied
                        && hosts::conflicting_entries(&required_agents)
                            .is_ok_and(|conflicts| conflicts.is_empty());
                    if no_stale_pins {
                        Some(hosts_error)
                    } else {
                        return Err(hosts_error);
                    }
                }
            }
        };

        // Keep verified agent addresses installed by apply_ranked. A VPN enabled
        // later may intercept loopback DNS even while the relay remains healthy.

        #[cfg(target_os = "windows")]
        let (hosts_fallback, browser_dns_confirmed, hosts_write_blocked) = {
            progress(Working("записываем настройки Windows"));
            let plan = nrpt::apply_compatible_rules(&plan, NRPT_TAG, "Antigravity DNS")?;
            nrpt_applied = true;
            followed_rules.via_relay = relay_ok;
            if let Err(error) = web_rules::save(&followed_rules) {
                // Setup itself succeeded; only the switch on VPN changes is lost.
                relay::log_event(&format!("Правила для смены VPN не сохранены: {error}"));
            }
            let latest_inventory = nrpt::inventory()?;
            // Avoid blindly restoring system DoH when active local NRPT is enabled
            // and no foreign/policy NRPT conflicts exist (#81).
            let was_doh_disabled = crate::net::doh::is_doh_disabled();
            match decide_windows_doh_action(
                &[&initial_inventory, &inventory, &latest_inventory],
                &plan,
            ) {
                WindowsDohAction::Disable => {
                    crate::net::doh::disable_system_doh()?;
                    if !was_doh_disabled {
                        doh_disabled_this_run = true;
                    }
                }
                WindowsDohAction::Restore => {
                    if let Err(error) = crate::net::doh::restore_system_doh() {
                        compatibility_notes.push(format!("Восстановление исходного DoH: {error}"));
                    }
                }
                WindowsDohAction::Preserve => {
                    compatibility_notes
                        .push("Существующие правила DNS и настройки системного DoH сохранены".into());
                }
            }
            let issues = match nrpt::ineffective_namespaces(&plan.rules) {
                Ok(issues) => issues,
                Err(error) => plan
                    .rules
                    .iter()
                    .map(|(namespace, _)| nrpt::EffectiveIssue {
                        namespace: namespace.clone(),
                        reason: format!("проверка действующей политики недоступна: {error}"),
                    })
                    .collect(),
            };
            let coverage = compatibility_coverage(&plan, &issues, skip_primary);
            let hosts_fallback = !coverage.agent_hosts.is_empty();
            flush_dns_cache()?;
            if hosts_fallback {
                if let Some(hosts_error) = deferred_hosts_error {
                    return Err(hosts_error);
                }
                progress(Working("проверяем запасной список адресов"));
                compatibility::verify_agent_pins(&coverage.agent_hosts, &ranked)?;
                compatibility_notes.push(format!(
                    "Antigravity: проверен резервный путь через hosts для {}",
                    coverage.agent_hosts.join(", ")
                ));
            }
            let hosts_write_blocked = if let Some(hosts_error) = deferred_hosts_error {
                relay::log_event(&format!(
                    "Запись hosts пропущена (работает через NRPT и релей): {hosts_error}"
                ));
                compatibility_notes.push(
                    "Файл hosts защищён от записи — обход настроен через системный DNS (NRPT)"
                        .into(),
                );
                true
            } else {
                false
            };
            compatibility_notes.extend(coverage.notes);
            (
                hosts_fallback,
                browser_dns_confirmed && coverage.browser_rules_effective,
                hosts_write_blocked,
            )
        };

        #[cfg(target_os = "macos")]
        {
            crate::net::doh::disable_system_doh()?;
            split_dns::apply(std::path::Path::new("/etc/resolver"), &rules)?;
        }
        #[cfg(target_os = "linux")]
        linux_dns::apply()?;
        #[cfg(not(windows))]
        flush_dns_cache()?;

        Ok(ApplyOutcome {
            sub_notes,
            relay_ok,
            hosts_fallback,
            browser_dns_confirmed,
            hosts_write_blocked,
            relay_note,
        })
    })();

    let ApplyOutcome {
        sub_notes,
        relay_ok,
        hosts_fallback,
        browser_dns_confirmed,
        hosts_write_blocked,
        relay_note,
    } = relay_update::finish_staging(apply_phase, || {
            let mut rollback_errors = Vec::new();
            if hosts_modified {
                let restore = match prev_hosts_owned.as_deref() {
                    Some([]) => hosts::remove_entries(),
                    Some(prev) => hosts::write_entries(prev),
                    None => Ok(()),
                };
                if let Err(err) = restore {
                    rollback_errors.push(format!("hosts: {err}"));
                }
            }
            #[cfg(windows)]
            if doh_disabled_this_run {
                if let Err(err) = crate::net::doh::restore_system_doh() {
                    rollback_errors.push(format!("DoH: {err}"));
                }
            }
            #[cfg(windows)]
            if nrpt_applied && !previously_healthy {
                if let Err(err) = nrpt::native_remove_nrpt_rules() {
                    rollback_errors.push(format!("NRPT: {err}"));
                }
            }
            if let Some(pending) = update.take() {
                if let Err(err) = pending.rollback() {
                    rollback_errors.push(err);
                }
            }
            let _ = flush_dns_cache();
            let result = if rollback_errors.is_empty() {
                Ok(())
            } else {
                Err(rollback_errors.join("; "))
            };
            crate::diagnostics::attempt::note_staging_rollback(result.is_ok());
            result
        })?;

    // All steps (`hosts`, NRPT / split_dns / linux_dns, and `flush_dns_cache`) succeeded:
    // commit the staged relay update now.
    if let Some(pending) = update.take() {
        pending.commit();
    }

    let browser_dns_confirmed = if browser_dns_confirmed {
        browser_web_reachable()
    } else {
        false
    };

    let mut msg = if relay_ok {
        format!(
            "Сеть настроена (релей {}:{})",
            active_listen_ip_str, LISTEN_PORT
        )
    } else if cfg!(target_os = "macos") {
        "Сеть настроена (/etc/resolver, без фона)".to_string()
    } else if cfg!(target_os = "linux") {
        "Сеть настроена (hosts)".to_string()
    } else if relay_note.is_empty() {
        "Сеть настроена".to_string()
    } else {
        format!("Сеть настроена; {}", relay_note)
    };
    if !sub_notes.is_empty() {
        msg.push_str(" | ");
        msg.push_str(&sub_notes.join("; "));
    }
    if !compatibility_notes.is_empty() {
        msg.push_str(" | ");
        msg.push_str(&compatibility_notes.join("; "));
    }
    Ok(NetworkSetup {
        message: msg,
        local_relay_running: relay_ok,
        hosts_fallback,
        hosts_write_blocked,
        system_routes: policy != RoutePolicy::Physical,
        browser_dns_confirmed,
        primary_skipped: skip_primary,
    })
}

struct RelayAnswers {
    agent_missing: Vec<&'static str>,
    browser_missing: Vec<&'static str>,
}

/// Validates relay startup A-answers. Missing Agent hosts always fail startup
/// (triggering rollback on upgrades), while missing browser-only canaries
/// (`SUBSTITUTION_CANARIES`) degrade cleanly to `browser_dns_confirmed = false`
/// on both fresh installs and upgrades.
fn check_relay_answers(
    answers: &RelayAnswers,
    local_dns_unavailable: impl FnOnce() -> bool,
) -> Result<(), String> {
    if !answers.agent_missing.is_empty() {
        if local_dns_unavailable() {
            return Err("Локальный UDP-порт 53 недоступен даже для тестового пакета".into());
        }
        return Err(format!(
            "Релей не вернул пригодный A-ответ для Agent ({})",
            answers.agent_missing.join(", ")
        ));
    }
    Ok(())
}

fn relay_answers(skip_primary: bool, probe: impl Fn(&str) -> bool + Sync) -> RelayAnswers {
    let agent: Vec<_> = NRPT_AGENT
        .iter()
        .copied()
        .filter(|host| !skip_primary || *host != PRIMARY_CLOUD_CODE)
        .collect();
    let hosts: std::collections::BTreeSet<_> =
        agent.iter().chain(SUBSTITUTION_CANARIES).copied().collect();
    let missing: std::collections::BTreeSet<_> = thread::scope(|scope| {
        let checks: Vec<_> = hosts
            .into_iter()
            .map(|host| {
                let probe = &probe;
                (host, scope.spawn(move || probe(host)))
            })
            .collect();
        checks
            .into_iter()
            .filter_map(|(host, result)| (!result.join().unwrap_or(false)).then_some(host))
            .collect()
    });
    RelayAnswers {
        agent_missing: agent
            .into_iter()
            .filter(|host| missing.contains(host))
            .collect(),
        browser_missing: SUBSTITUTION_CANARIES
            .iter()
            .copied()
            .filter(|host| missing.contains(host))
            .collect(),
    }
}

#[cfg(windows)]
fn relay_returns_address_within(host: &str, timeout: Duration) -> bool {
    relay_returns_address_on(relay::listen_ipv4(), host, timeout)
}

fn relay_returns_address_on(ip: std::net::Ipv4Addr, host: &str, timeout: Duration) -> bool {
    let query = client::build_query(host, 0xA651);
    client::query_raw_via(&query, ip, 0, timeout)
        .is_ok_and(|reply| has_usable_a_answer(&query, &reply))
}

fn previous_relay_alive(ip: std::net::Ipv4Addr) -> bool {
    relay_ready_on(ip, Duration::from_millis(500))
        && (relay_dns_health_on(ip, Duration::from_millis(300))
            || relay_returns_address_on(ip, provider::DAILY_CLOUD_CODE, Duration::from_millis(800)))
}

fn has_usable_a_answer(query: &[u8], reply: &[u8]) -> bool {
    client::response_matches(query, reply)
        && client::is_successful_response(reply)
        && client::answer_addrs(reply)
            .into_iter()
            .any(|address| match address {
                std::net::IpAddr::V4(ip) => {
                    !ip.is_unspecified()
                        && !ip.is_loopback()
                        && !ip.is_private()
                        && !ip.is_link_local()
                        && !ip.is_multicast()
                        && !ip.is_broadcast()
                }
                std::net::IpAddr::V6(_) => false,
            })
}

#[cfg(target_os = "linux")]
pub fn apply_linux_dns_on_service_start() -> Result<(), String> {
    // Manual setup holds the lock and verifies the data path before applying
    // DNS itself. ExecStartPost must not modify system DNS in the meantime.
    let Some(_configuration) = try_configuration_lock()? else {
        return Ok(());
    };
    if !wait_for_ready(Duration::from_secs(4), relay_ready) {
        return Err("DNS-служба не подтвердила готовность; настройки DNS сохранены".into());
    }
    linux_dns::apply()
}

#[cfg(any(windows, test))]
fn is_hosts_access_denied(error: &str) -> bool {
    let lower = error.to_lowercase();
    lower.contains("отказано в доступе")
        || lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("os error 5)")
        || lower.contains("os error 32)")
        || lower.contains("sharing violation")
        || lower.contains("процесс не может получить доступ к файлу")
        || lower.contains("being used by another process")
}

/// Synthetic loopback IP returned by a competing `ag_dns.exe` fork
/// (`127.'A'.'G'.1` = `127.65.71.1`, seen in #92, #98, and #138).
pub const FOREIGN_AG_DNS_ANSWER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(127, 65, 71, 1);

/// Returns `true` for any IPv4 address in `127.65.71.0/24` (`127.'A'.'G'.*`, e.g.
/// `127.65.71.1`, `.2`, `.3`) used by competing `ag_dns.exe` forks (#92, #98, #138).
pub fn is_foreign_ag_dns_ip(ip: std::net::IpAddr) -> bool {
    matches!(ip, std::net::IpAddr::V4(v4) if matches!(v4.octets(), [127, 65, 71, _]))
}

/// Returns `true` if any decoded DNS answer belongs to the foreign `127.65.71.0/24` range.
pub fn has_foreign_ag_dns_answer(addrs: &[std::net::IpAddr]) -> bool {
    addrs.iter().copied().any(is_foreign_ag_dns_ip)
}

/// Result of the fast port-53 preflight check performed before route discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port53Preflight {
    pub selected_listen_ip: Option<std::net::Ipv4Addr>,
    pub switched_from_default: bool,
    pub conflicting_owners: Vec<crate::system::process::UdpPortOwner>,
    pub foreign_127_65_71_1_detected: bool,
    pub wildcard_conflict: bool,
}

impl Port53Preflight {
    /// Actionable Russian conflict message for local UI (includes full foreign paths
    /// and Windows service names such as `SharedAccess`/ICS; never auto-kills).
    pub fn ui_conflict_message(&self) -> String {
        let base = "Локальный UDP-порт 53 занят другой программой (VPN, AdGuard или DNS-фильтр)";
        let mut parts = Vec::new();
        if !self.conflicting_owners.is_empty() {
            let labels: Vec<String> = self
                .conflicting_owners
                .iter()
                .map(|o| o.ui_label())
                .collect();
            parts.push(format!("{base}: {}", labels.join(", ")));
        } else {
            parts.push(base.to_string());
        }
        if self.foreign_127_65_71_1_detected {
            parts.push(
                "Обнаружен сторонний обход Antigravity (ответ из 127.65.71.0/24, например 127.65.71.1, на порту 53) — остановите или удалите его перед настройкой"
                    .into(),
            );
        }
        if self.conflicting_owners.iter().any(|o| o.is_foreign_ag_dns) {
            parts.push(
                "Запущен чужой ag_dns.exe из другой папки — остановите его вручную и повторите настройку"
                    .into(),
            );
        }
        if self.conflicting_owners.iter().any(|o| {
            o.windows_services
                .iter()
                .any(|s| s.eq_ignore_ascii_case("SharedAccess"))
        }) {
            parts.push(
                "Порт 53 занят службой Windows SharedAccess (ICS) — если общий доступ к интернету не используется, отключите службу SharedAccess в services.msc"
                    .into(),
            );
        }
        parts.join(". ")
    }

    pub fn switched_notice(&self, active_ip: std::net::Ipv4Addr) -> String {
        let mut details = Vec::new();
        if !self.conflicting_owners.is_empty() {
            let labels: Vec<String> = self
                .conflicting_owners
                .iter()
                .map(|o| o.ui_label())
                .collect();
            details.push(labels.join(", "));
        }
        if self.foreign_127_65_71_1_detected {
            details.push("сторонний DNS ответил из 127.65.71.0/24 (127.65.71.1)".into());
        }
        if details.is_empty() {
            format!(
                "Порт 53 на {LISTEN_IP} занят — релей автоматически перенесён на {active_ip}:53"
            )
        } else {
            format!(
                "Порт 53 на {LISTEN_IP} занят ({}) — релей автоматически перенесён на {active_ip}:53",
                details.join("; ")
            )
        }
    }

    fn safe_switched_log(&self, active_ip: std::net::Ipv4Addr) -> String {
        let labels: Vec<String> = self
            .conflicting_owners
            .iter()
            .map(|o| o.safe_label())
            .collect();
        if labels.is_empty() {
            format!("Порт 53 на {LISTEN_IP} занят; релей перенесён на {active_ip}:53")
        } else {
            format!(
                "Порт 53 на {LISTEN_IP} занят ({}); релей перенесён на {active_ip}:53",
                labels.join(", ")
            )
        }
    }

    /// Privacy-safe summary suitable for public `diagnostics.json` (no raw paths).
    #[allow(dead_code)]
    pub fn safe_json_summary(&self) -> serde_json::Value {
        let owners: Vec<_> = self
            .conflicting_owners
            .iter()
            .map(|o| o.safe_json_summary())
            .collect();
        serde_json::json!({
            "selected_listen_ip": self.selected_listen_ip.map(|ip| ip.to_string()),
            "switched_from_default": self.switched_from_default,
            "wildcard_conflict": self.wildcard_conflict,
            "foreign_127_65_71_1_detected": self.foreign_127_65_71_1_detected,
            "conflicting_owners": owners,
        })
    }
}

#[cfg(test)]
fn port_53_busy_message(owners: &[String]) -> String {
    let base = "Локальный UDP-порт 53 занят другой программой (VPN, AdGuard или DNS-фильтр)";
    if owners.is_empty() {
        base.into()
    } else {
        format!("{base}: {}", owners.join(", "))
    }
}

/// Sends a single short DNS A query to `(ip, 53)` and returns decoded answers if a
/// matching DNS reply was received (used to detect foreign DNS / `127.65.71.1`).
pub fn probe_foreign_dns_answers(
    ip: std::net::Ipv4Addr,
    timeout: Duration,
) -> Option<Vec<std::net::IpAddr>> {
    let query = client::build_query(PRIMARY_CLOUD_CODE, 0xA653);
    let reply = client::query_raw_to(
        &query,
        std::net::SocketAddrV4::new(ip, LISTEN_PORT),
        0,
        timeout,
    )
    .ok()?;
    client::response_matches(&query, &reply).then(|| client::answer_addrs(&reply))
}

/// Checks whether a foreign DNS server (e.g. AdGuard or a VPN DNS filter) is
/// already answering UDP port 53 on `ip` while our own health port is silent.
fn foreign_dns_on_port_53_at(ip: std::net::Ipv4Addr) -> bool {
    probe_foreign_dns_answers(ip, Duration::from_millis(600)).is_some()
}

/// Verifies that binding `(ip, 53)` actually receives loopback UDP packets rather
/// than being shadowed by a wildcard `0.0.0.0:53` listener.
fn specific_bind_wins_over_wildcard(ip: std::net::Ipv4Addr) -> bool {
    let Ok(dns) = std::net::UdpSocket::bind((ip, LISTEN_PORT)) else {
        return false;
    };
    let Ok(health) = std::net::UdpSocket::bind((ip, relay::HEALTH_PORT)) else {
        return false;
    };
    let _ = dns.set_read_timeout(Some(Duration::from_millis(120)));
    let Ok(sender) = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)) else {
        return true;
    };
    let probe = client::build_query(relay::HEALTH_NAME, 0xA658);
    if sender.send_to(&probe, (ip, LISTEN_PORT)).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let received = matches!(dns.recv_from(&mut buf), Ok((n, _)) if buf[..n] == probe);
    drop(health);
    drop(dns);
    received
}

fn select_preferred_own_ip(
    saved_ip: std::net::Ipv4Addr,
    default_ip: std::net::Ipv4Addr,
    foreign_owners: &[crate::system::process::UdpPortOwner],
    mut is_ready: impl FnMut(std::net::Ipv4Addr) -> bool,
) -> Option<std::net::Ipv4Addr> {
    let has_confirmed_foreign_on = |ip: std::net::Ipv4Addr| {
        foreign_owners
            .iter()
            .any(|o| o.bind_addr == ip && o.executable_path.is_some())
    };
    if !has_confirmed_foreign_on(saved_ip) && is_ready(saved_ip) {
        Some(saved_ip)
    } else if saved_ip != default_ip && !has_confirmed_foreign_on(default_ip) && is_ready(default_ip)
    {
        Some(default_ip)
    } else {
        None
    }
}

/// Fast port-53 preflight: inspects `0.0.0.0:53`, default loopback IP (`127.0.0.53:53`),
/// probes for competing `ag_dns.exe` (`127.65.71.1`), and picks a free IP from the
/// dynamic loopback pool (`127.0.0.53..=127.0.0.59`) if the default is occupied by a
/// foreign specific-IP binder.
pub fn preflight_port_53() -> Port53Preflight {
    let default_ip: std::net::Ipv4Addr = LISTEN_IP.parse().unwrap();
    let saved_ip = relay::listen_ipv4();
    let pool = relay::listen_pool_ipv4();

    let mut detailed = crate::system::process::udp_port_owners_detailed(default_ip, LISTEN_PORT);
    if saved_ip != default_ip {
        for owner in crate::system::process::udp_port_owners_detailed(saved_ip, LISTEN_PORT) {
            if !detailed
                .iter()
                .any(|o| o.pid == owner.pid && o.bind_addr == owner.bind_addr)
            {
                detailed.push(owner);
            }
        }
    }

    let mut foreign_owners: Vec<_> = detailed
        .into_iter()
        .filter(|owner| !owner.is_our_service)
        .collect();

    let preferred_own = select_preferred_own_ip(saved_ip, default_ip, &foreign_owners, |ip| {
        relay_ready_on(ip, Duration::from_millis(150))
    });
    if let Some(own_ip) = preferred_own {
        // When our own health port responds on `own_ip`, any uninspectable PID bound
        // exclusively to `own_ip` (e.g. under EDR restrictions) belongs to our own relay.
        foreign_owners.retain(|o| !(o.bind_addr == own_ip && o.executable_path.is_none()));
    }

    let wildcard_conflict = foreign_owners.iter().any(|o| o.bind_addr.is_unspecified());
    let default_blocked = preferred_own != Some(default_ip)
        && (foreign_owners
            .iter()
            .any(|o| o.bind_addr == default_ip || o.bind_addr.is_unspecified())
            || !relay::can_bind_listen_ip(default_ip));

    let foreign_127_65_71_1_detected = if default_blocked {
        probe_foreign_dns_answers(default_ip, Duration::from_millis(350))
            .is_some_and(|addrs| has_foreign_ag_dns_answer(&addrs))
    } else {
        false
    };

    if default_blocked || foreign_127_65_71_1_detected {
        for extra in crate::system::process::foreign_ag_dns_processes() {
            if !foreign_owners.iter().any(|o| o.pid == extra.pid) {
                foreign_owners.push(extra);
            }
        }
    }

    let selected_listen_ip = relay::select_listen_ip_from(&pool, preferred_own, |ip| {
        if foreign_owners.iter().any(|o| o.bind_addr == ip) {
            return false;
        }
        let exact_foreign = crate::system::process::udp_port_owners_detailed(ip, LISTEN_PORT)
            .into_iter()
            .any(|o| !o.is_our_service && o.bind_addr == ip);
        if exact_foreign {
            return false;
        }
        if !relay::can_bind_listen_ip(ip) {
            return false;
        }
        if wildcard_conflict {
            if specific_bind_wins_over_wildcard(ip) {
                return true;
            }
            // Only reject if the wildcard listener actually answers queries on `ip:53`
            // (not when a TUN VPN drops all loopback UDP:53 packets).
            if probe_foreign_dns_answers(ip, Duration::from_millis(200)).is_some() {
                return false;
            }
        }
        true
    });

    let switched_from_default = selected_listen_ip.is_some_and(|ip| ip != default_ip);
    Port53Preflight {
        selected_listen_ip,
        switched_from_default,
        conflicting_owners: foreign_owners,
        foreign_127_65_71_1_detected,
        wildcard_conflict,
    }
}

/// Verifies that the main web surfaces resolve through a non-direct proxy and
/// pass TLS/HTTP after DNS rules are active.
fn browser_web_reachable() -> bool {
    const WEB_HOSTS: [&str; 2] = ["gemini.google.com", "aistudio.google.com"];
    thread::scope(|scope| {
        let probes: Vec<_> = WEB_HOSTS
            .into_iter()
            .map(|host| scope.spawn(move || health::probe_host(host)))
            .collect();
        probes.into_iter().all(|handle| {
            handle
                .join()
                .ok()
                .is_some_and(|report| report.error.is_none() && !report.looks_like_google)
        })
    })
}

pub(crate) fn relay_ready_on(ip: std::net::Ipv4Addr, timeout: Duration) -> bool {
    let query = client::build_query(relay::HEALTH_NAME, 0xA652);
    client::query_raw_to(
        &query,
        std::net::SocketAddrV4::new(ip, relay::HEALTH_PORT),
        0,
        timeout,
    )
    .is_ok_and(|reply| {
        client::answer_addrs(&reply) == vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]
    })
}

pub(crate) fn relay_ready(timeout: Duration) -> bool {
    relay_ready_on(relay::listen_ipv4(), timeout)
}

/// Probes `HEALTH_NAME` on the primary DNS port 53 of `ip` to verify UDP:53 reaches
/// `ag_dns` (distinguishing WFP/firewall block on port 53 from upstream DoH errors, #76).
pub fn relay_dns_health_on(ip: std::net::Ipv4Addr, timeout: Duration) -> bool {
    let query = client::build_query(relay::HEALTH_NAME, 0xA654);
    client::query_raw_to(
        &query,
        std::net::SocketAddrV4::new(ip, LISTEN_PORT),
        0,
        timeout,
    )
    .is_ok_and(|reply| {
        client::answer_addrs(&reply) == vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]
    })
}

/// Probes `HEALTH_NAME` on the active relay listen IP's primary DNS port 53 (#76).
#[allow(dead_code)]
pub fn relay_dns_health(timeout: Duration) -> bool {
    relay_dns_health_on(relay::listen_ipv4(), timeout)
}

pub(crate) fn wait_for_ready(budget: Duration, mut probe: impl FnMut(Duration) -> bool) -> bool {
    let deadline = std::time::Instant::now() + budget;
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        if left.is_zero() {
            break;
        }
        if probe(left.min(Duration::from_millis(250))) {
            return true;
        }
        thread::sleep(
            deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(Duration::from_millis(100)),
        );
    }
    false
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[test]
    fn substitution_probes_run_concurrently_once_per_host() {
        let calls = std::sync::Mutex::new(Vec::new());
        let started = std::time::Instant::now();
        let result = substitutions_by_host(
            NRPT_AGENT
                .iter()
                .copied()
                .chain(SUBSTITUTION_CANARIES.iter().copied())
                .chain([".gemini.google.com"]),
            |host| {
                calls.lock().unwrap().push(host.to_string());
                std::thread::sleep(Duration::from_millis(200));
                if host == "generativelanguage.googleapis.com" {
                    vec!["192.0.2.1".into()]
                } else {
                    Vec::new()
                }
            },
        );
        // Seven distinct hosts at 200 ms each would take 1.4 s sequentially.
        assert!(started.elapsed() < Duration::from_millis(1000));
        let mut calls = calls.into_inner().unwrap();
        calls.sort();
        let before = calls.len();
        calls.dedup();
        assert_eq!(before, calls.len(), "a host was probed twice");
        assert_eq!(calls.len(), 7);
        assert_eq!(result["generativelanguage.googleapis.com"], ["192.0.2.1"]);
        assert!(result["gemini.google.com"].is_empty());
    }

    #[test]
    fn relay_requires_a_matching_address_answer_for_a_public_domain() {
        use std::net::Ipv4Addr;
        let query = client::build_query(provider::DAILY_CLOUD_CODE, 17);
        assert!(!has_usable_a_answer(
            &query,
            &client::nodata_response(&query)
        ));
        assert!(!has_usable_a_answer(
            &query,
            &client::servfail_response(&query)
        ));
        for ip in [
            [0, 0, 0, 0],
            [127, 0, 0, 1],
            [169, 254, 0, 1],
            [10, 0, 0, 1],
            [224, 0, 0, 1],
            [255; 4],
        ] {
            let reply = client::address_response(&query, &[Ipv4Addr::from(ip)]).unwrap();
            assert!(!has_usable_a_answer(&query, &reply));
        }
        let address = Ipv4Addr::new(192, 0, 2, 17);
        let wrong_query = client::build_query("other.test", 17);
        let wrong_reply = client::address_response(&wrong_query, &[address]).unwrap();
        assert!(!has_usable_a_answer(&query, &wrong_reply));
        assert!(has_usable_a_answer(
            &query,
            &client::address_response(&query, &[address]).unwrap()
        ));
    }

    #[test]
    fn relay_can_report_browser_failure_separately_from_agent() {
        let browser_host = "aistudio.google.com";
        let status = relay_answers(false, |host| host != browser_host);
        assert!(status.agent_missing.is_empty());
        assert_eq!(status.browser_missing, [browser_host]);

        let status = relay_answers(false, |host| host != provider::DAILY_CLOUD_CODE);
        assert_eq!(status.agent_missing, [provider::DAILY_CLOUD_CODE]);
        assert!(status.browser_missing.is_empty());

        let status = relay_answers(true, |host| {
            assert_ne!(host, PRIMARY_CLOUD_CODE);
            true
        });
        assert!(status.agent_missing.is_empty());
        assert!(status.browser_missing.is_empty());
    }

    #[test]
    fn upgrade_degrades_cleanly_on_browser_only_canary_miss_but_rolls_back_on_agent_miss() {
        let browser_only_miss = relay_answers(false, |host| host != "aistudio.google.com");
        assert!(browser_only_miss.agent_missing.is_empty());
        assert_eq!(browser_only_miss.browser_missing, ["aistudio.google.com"]);

        // On upgrade (previously_healthy = true), missing only browser canaries must NOT
        // trigger a hard error/rollback; it degrades cleanly to browser_dns_confirmed = false.
        let startup = check_relay_answers(&browser_only_miss, || false);
        let relay_error = relay_update::allow_relay_fallback(startup, true, true)
            .expect("browser-only canary miss must not roll back a healthy upgrade");
        assert!(relay_error.is_none());
        let relay_ok = relay_error.is_none();
        let browser_dns_confirmed = relay_ok && browser_only_miss.browser_missing.is_empty();
        assert!(!browser_dns_confirmed);

        // Missing any NRPT_AGENT host MUST still fail startup and roll back on upgrade.
        let agent_miss = relay_answers(false, |host| host != provider::DAILY_CLOUD_CODE);
        let startup = check_relay_answers(&agent_miss, || false);
        let err = relay_update::allow_relay_fallback(startup, true, true)
            .expect_err("agent miss must still fail and roll back on upgrade");
        assert!(err.contains(provider::DAILY_CLOUD_CODE), "{err}");

        // Port 53 unavailable still reports the specific local UDP-53 message.
        let err = check_relay_answers(&agent_miss, || true).unwrap_err();
        assert!(err.contains("UDP-порт 53"), "{err}");
    }

    #[test]
    fn foreign_ag_dns_detects_full_127_65_71_slash_24_and_rejects_our_loopback_pool() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        for last_octet in [0u8, 1, 2, 3, 42, 255] {
            let ip = IpAddr::V4(Ipv4Addr::new(127, 65, 71, last_octet));
            assert!(is_foreign_ag_dns_ip(ip), "expected {ip} to be foreign");
            assert!(
                has_foreign_ag_dns_answer(&[ip]),
                "expected answer {ip} to trigger foreign detection"
            );
        }

        // Our relay loopback pool (127.0.0.53..=127.0.0.59), 127.0.0.1, other 127.x, and IPv6
        // must NOT be matched as 127.65.71.0/24.
        for ip_str in relay::LOOPBACK_POOL_RANGE
            .iter()
            .copied()
            .chain(["127.0.0.1", "127.65.70.1", "127.65.72.1", "45.131.64.204"])
        {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                !is_foreign_ag_dns_ip(ip),
                "did not expect {ip} to match 127.65.71.0/24"
            );
        }
        assert!(!is_foreign_ag_dns_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!has_foreign_ag_dns_answer(&[
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
            IpAddr::V4(Ipv4Addr::new(45, 131, 64, 204)),
        ]));
    }

    #[test]
    fn slow_probe_cannot_multiply_the_startup_budget() {
        let start = std::time::Instant::now();
        let mut calls = 0;
        assert!(!wait_for_ready(Duration::from_millis(40), |left| {
            calls += 1;
            thread::sleep(left);
            false
        }));
        assert_eq!(calls, 1);
        assert!(start.elapsed() < Duration::from_millis(200));
    }
    #[test]
    fn ready_probe_finishes_without_waiting_out_the_budget() {
        let start = std::time::Instant::now();
        assert!(wait_for_ready(Duration::from_secs(4), |_| true));
        assert!(start.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn port_53_preflight_messages_surface_full_path_in_ui_and_sanitize_json() {
        let foreign_owner = crate::system::process::UdpPortOwner {
            pid: 9028,
            name: "ag_dns.exe".into(),
            bind_addr: std::net::Ipv4Addr::new(127, 0, 0, 53),
            executable_path: Some(std::path::PathBuf::from(
                r"C:\Users\SECRET_USER\Desktop\other_bypass\ag_dns.exe",
            )),
            is_our_service: false,
            is_foreign_ag_dns: true,
            windows_services: Vec::new(),
            path_category: "user_profile",
        };
        let ics_owner = crate::system::process::UdpPortOwner {
            pid: 3168,
            name: "svchost.exe".into(),
            bind_addr: std::net::Ipv4Addr::UNSPECIFIED,
            executable_path: Some(std::path::PathBuf::from(r"C:\Windows\System32\svchost.exe")),
            is_our_service: false,
            is_foreign_ag_dns: false,
            windows_services: vec!["SharedAccess".into()],
            path_category: "windows_system",
        };
        let preflight = Port53Preflight {
            selected_listen_ip: None,
            switched_from_default: false,
            conflicting_owners: vec![foreign_owner, ics_owner],
            foreign_127_65_71_1_detected: true,
            wildcard_conflict: true,
        };
        let ui = preflight.ui_conflict_message();
        assert!(ui.contains("SECRET_USER"), "{ui}");
        assert!(ui.contains("127.65.71.1"), "{ui}");
        assert!(ui.contains("SharedAccess"), "{ui}");
        assert_eq!(
            crate::diagnostics::attempt::classify_error("network", &ui, None, None).reason,
            "port_53_busy"
        );

        let json = preflight.safe_json_summary().to_string();
        assert!(!json.contains("SECRET_USER"), "{json}");
        assert!(
            json.contains("\"path_category\":\"user_profile\""),
            "{json}"
        );
        assert!(
            json.contains("\"foreign_127_65_71_1_detected\":true"),
            "{json}"
        );
        assert!(json.contains("SharedAccess"), "{json}");

        let switched = preflight.switched_notice(std::net::Ipv4Addr::new(127, 0, 0, 54));
        assert!(switched.contains("127.0.0.54"), "{switched}");
        assert!(switched.contains("127.65.71.1"), "{switched}");
        let safe_log = preflight.safe_switched_log(std::net::Ipv4Addr::new(127, 0, 0, 54));
        assert!(!safe_log.contains("SECRET_USER"), "{safe_log}");
    }

    #[test]
    fn dynamic_listen_ip_feeds_into_assembled_dns_rules() {
        let agent_rules = vec![("daily-cloudcode-pa.googleapis.com".to_string(), vec![])];
        let rules = assemble_dns_rules_for("127.0.0.54", &agent_rules, &[], &[], true, false);
        assert!(rules.iter().all(|(_, servers)| servers == "127.0.0.54"));
    }

    #[test]
    fn preferred_own_ip_tolerates_uninspectable_pid_when_health_port_is_ready() {
        use std::net::Ipv4Addr;
        let ip = Ipv4Addr::new(127, 0, 0, 1);
        let uninspectable = crate::system::process::UdpPortOwner {
            pid: 777,
            name: "ag_dns".into(),
            bind_addr: ip,
            executable_path: None,
            is_our_service: false,
            is_foreign_ag_dns: false,
            windows_services: Vec::new(),
            path_category: "unknown",
        };
        assert_eq!(
            select_preferred_own_ip(
                ip,
                ip,
                std::slice::from_ref(&uninspectable),
                |candidate| candidate == ip
            ),
            Some(ip)
        );
        // When health port is NOT ready, do not claim ownership.
        assert_eq!(
            select_preferred_own_ip(ip, ip, std::slice::from_ref(&uninspectable), |_| false),
            None
        );

        // When a confirmed foreign executable holds `ip`, do NOT claim ownership even if health replies.
        let confirmed_foreign = crate::system::process::UdpPortOwner {
            pid: 888,
            name: "AdGuard".into(),
            bind_addr: ip,
            executable_path: Some(std::path::PathBuf::from("/Applications/AdGuard.app")),
            is_our_service: false,
            is_foreign_ag_dns: false,
            windows_services: Vec::new(),
            path_category: "other_local",
        };
        assert_eq!(
            select_preferred_own_ip(ip, ip, &[confirmed_foreign], |_| true),
            None
        );
    }
}

pub fn remove_dns_rules() -> Result<(), String> {
    remove_dns_configuration(true)
}

fn remove_dns_configuration(restore_tcp: bool) -> Result<(), String> {
    let mut errors = Vec::new();
    let _configuration = configuration_lock()?;
    // Stop the background writer, but retain its directory and every backup.
    // Restore the system resolver while its DNS worker is still answering.
    #[cfg(target_os = "linux")]
    linux_dns::remove()?;
    crate::system::service::disable()?;
    // Remove obsolete files: the marker from the experimental TUN mode and
    // the route score table that releases before 2.2.1 maintained.
    for legacy in [
        relay::log_dir().join("hosts-mode"),
        config::directory().join("route-health.json"),
        config::directory().join("route-health.lock"),
    ] {
        match std::fs::remove_file(legacy) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    if let Err(e) = crate::net::hosts::remove_entries() {
        errors.push(e);
    }
    if let Err(e) = crate::net::doh::restore_system_doh() {
        errors.push(e);
    }
    if restore_tcp {
        if let Err(e) = crate::net::socket::restore_current_network_stack() {
            errors.push(e);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Err(e) = remove_static_routes() {
            errors.push(e);
        }
        if let Err(e) = web_rules::forget() {
            errors.push(e);
        }
        if let Err(e) = crate::net::nrpt::native_remove_nrpt_rules() {
            errors.push(e);
        }
        if crate::net::nrpt::get_nrpt_status_info().0 != 0 {
            errors.push("Не все правила NRPT удалены".into());
        }
        if let Err(e) = crate::net::nrpt::restore_foreign_nrpt_backup() {
            errors.push(e);
        }
    }
    #[cfg(target_os = "macos")]
    {
        errors.extend(split_dns::remove(
            std::path::Path::new("/etc/resolver"),
            &nrpt_domains(),
        ));
    }
    if let Err(error) = flush_dns_cache() {
        errors.push(error);
    }
    resolvers::invalidate_network_caches();
    if errors.is_empty() {
        relay::save_route_policy(RoutePolicy::Physical)?;
        relay::clear_listen_ip_config()?;
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
