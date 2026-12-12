//! Rank substituted proxy IPs by TLS speed and keep a short fallback list.
//!
//! Certificate and HTTP checks run when the user enables the bypass.
//! No scheduled rescans or model-response measurements.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::net::hosts::write_entries as write_hosts_entries;
use crate::net::provider::{
    is_known_ru_relay_ip, GEOHIDE_EU_DOH, GEOHIDE_PROXY_V4, NRPT_AGENT, PRIMARY_CLOUD_CODE,
};
use crate::net::relay;
use crate::net::resolver_pool::{self, Provider, Transport};
use crate::net::resolvers;
use crate::net::routes;

const MAX_FALLBACKS: usize = 3;
/// Quarantine duration for a pinned relay IP that fails transport/TLS or returns HTTP >= 500.
pub(super) const QUARANTINE_TTL: Duration = Duration::from_secs(20 * 60);
/// Rolling window bounding automatic pin rotations to at most one full candidate cycle.
pub(super) const ROTATION_CYCLE_WINDOW: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedHost {
    pub host: String,
    pub ips: Vec<(Ipv4Addr, u128)>,
}

/// The furthest stage reached by any candidate of a host that failed
/// verification. Declaration order is the order of the stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum FailureStage {
    NoAddresses,
    Tcp,
    Tls,
    Certificate,
    Http,
}

impl FailureStage {
    fn classify(error: &str) -> Self {
        if let Some(detail) = error.strip_prefix("TLS/certificate:") {
            let detail = detail.to_lowercase();
            let certificate = [
                "certif",
                "trust",
                "verify",
                "issuer",
                "self signed",
                "self-signed",
                "сертифик",
                "довер",
            ]
            .iter()
            .any(|word| detail.contains(word));
            if certificate {
                Self::Certificate
            } else {
                Self::Tls
            }
        } else if error.starts_with("TLS") {
            Self::Tls
        } else if error.starts_with("HTTP") {
            Self::Http
        } else {
            Self::Tcp
        }
    }

    fn furthest(errors: &[String]) -> Self {
        errors
            .iter()
            .map(|error| Self::classify(error))
            .max()
            .unwrap_or(Self::NoAddresses)
    }

    fn label(self) -> &'static str {
        match self {
            Self::NoAddresses => "DNS не вернул адресов",
            Self::Tcp => "нет TCP-подключения",
            Self::Tls => "обрыв TLS",
            Self::Certificate => "сертификат не прошёл проверку",
            Self::Http => "сервер отвечает ошибкой HTTP 5xx",
        }
    }

    fn advice(self) -> &'static str {
        match self {
            Self::NoAddresses => {
                "Проверьте подключение к интернету и повторите. Если не поможет, добавьте другой DNS-провайдер в network.json"
            }
            Self::Tcp => {
                "Проверьте, не блокируют ли подключение файрвол, антивирус или VPN с Kill Switch, и повторите через несколько минут"
            }
            Self::Tls => {
                "Похоже на блокировку по имени сайта у интернет-провайдера. Повторите позже, попробуйте другую сеть (например, мобильный интернет) или VPN с обфускацией трафика"
            }
            Self::Certificate => {
                "Если антивирус проверяет HTTPS-трафик, отключите эту проверку или добавьте исключение для *.googleapis.com"
            }
            Self::Http => "Релей временно перегружен. Повторите через несколько минут",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct HostFailure {
    pub host: String,
    pub attempted: usize,
    pub stage: FailureStage,
}

pub(super) struct Discovery {
    pub ranked: Vec<RankedHost>,
    pub failures: Vec<HostFailure>,
}

pub fn rank_path() -> PathBuf {
    relay::log_dir().join("proxy_rank.conf")
}

/// The fastest verified address of every ranked host (the same leader that
/// `apply_hosts` pins), for the relay to answer with.
pub(super) fn leader_addresses() -> Vec<(String, Ipv4Addr)> {
    leader_addresses_from(&load())
}

fn leader_addresses_from(ranked: &[RankedHost]) -> Vec<(String, Ipv4Addr)> {
    ranked
        .iter()
        .filter_map(|entry| entry.ips.first().map(|&(ip, _)| (entry.host.clone(), ip)))
        .collect()
}

#[cfg(windows)]
pub(super) fn saved_addresses(host: &str) -> Vec<Ipv4Addr> {
    load()
        .into_iter()
        .find(|entry| entry.host == host)
        .map(|entry| entry.ips.into_iter().map(|(address, _)| address).collect())
        .unwrap_or_default()
}

pub(super) fn geohide_proxy_seeds(pool: &[Provider]) -> &'static [&'static str] {
    if pool.iter().any(
        |provider| matches!(&provider.transport, Transport::Doh(doh) if doh.url == GEOHIDE_EU_DOH),
    ) {
        GEOHIDE_PROXY_V4
    } else {
        &[]
    }
}

/// A direct Google IP is only a usable bypass candidate when its route
/// actually traverses a VPN tunnel (full or split-tunnel). Without a VPN,
/// direct Google IPs answer `HEAD /` quickly with HTTP 404 and would outrank
/// proxies while failing regional checks.
/// Known Russian / geo-blocked relays (`KNOWN_RU_RELAY_IPS`) are never allowed.
fn address_allowed_for_ranking(address: IpAddr, is_vpn_route: impl Fn(Ipv4Addr) -> bool) -> bool {
    if is_known_ru_relay_ip(address) {
        return false;
    }
    match address {
        IpAddr::V4(ip) => !resolvers::looks_google(&address) || is_vpn_route(ip),
        IpAddr::V6(_) => false,
    }
}

fn address_routed_via_vpn(ip: Ipv4Addr) -> bool {
    #[cfg(windows)]
    {
        super::egress::windows_route_is_vpn(ip)
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
        false
    }
}

/// Runs `work` concurrently across `items` using `std::thread::scope`,
/// returning results in the exact deterministic order of `items`.
fn run_parallel_ordered<T, R, F>(items: &[T], work: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let work = &work;
    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .iter()
            .map(|item| scope.spawn(move || work(item)))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("parallel discovery worker panicked"))
            .collect()
    })
}

pub(super) fn discover_agent(
    if_index: u32,
    policy: routes::RoutePolicy,
    prepare_routes: &mut dyn FnMut(&[Ipv4Addr]) -> Result<(), String>,
    progress: &mut dyn FnMut(super::SetupProgress<'_>),
) -> Result<Discovery, String> {
    use super::SetupProgress::{Detail, Working};
    let previous = load();
    let geohide_seeds = geohide_proxy_seeds(&resolver_pool::load()?);
    let agent_hosts: Vec<String> = NRPT_AGENT
        .iter()
        .map(|name| name.trim_start_matches('.').to_string())
        .collect();

    progress(Working(&format!(
        "ищем адреса ({} серверов Google параллельно)",
        agent_hosts.len()
    )));
    let lookup_results = run_parallel_ordered(&agent_hosts, |host| {
        resolvers::candidate_addrs_report(host, if_index)
    });

    let mut host_candidates = Vec::with_capacity(agent_hosts.len());
    let mut addresses = std::collections::BTreeSet::new();
    let mut any_provider_answered = false;
    for (host, result) in agent_hosts.into_iter().zip(lookup_results) {
        let (mut candidates, answered) = result?;
        any_provider_answered |= answered;
        if let Some(old) = previous.iter().find(|h| h.host == host) {
            for (ip, _) in &old.ips {
                let a = IpAddr::V4(*ip);
                if !candidates.contains(&a) {
                    candidates.push(a);
                }
            }
        }
        for seed in geohide_seeds {
            if let Ok(v4) = seed.parse::<Ipv4Addr>() {
                let a = IpAddr::V4(v4);
                if !candidates.contains(&a) {
                    candidates.push(a);
                }
            }
        }
        // Test the same physical path that will be used after pinning. Custom
        // DoH answers can introduce proxy IPs absent from the built-in routes.
        // Never allow non-VPN direct Google IPs (including stale ones from an
        // old rank file) to outrank real proxies.
        let candidates: Vec<_> = candidates
            .into_iter()
            .filter(|ip| address_allowed_for_ranking(*ip, address_routed_via_vpn))
            .take(32)
            .collect();
        addresses.extend(candidates.iter().filter_map(|ip| match ip {
            IpAddr::V4(ip) => Some(*ip),
            _ => None,
        }));
        host_candidates.push((host, candidates));
    }

    // The same relay often serves several names. Inspect its OS route once
    // before probing TLS separately with each host's SNI.
    progress(Working("проверяем путь до найденных адресов"));
    prepare_routes(&addresses.into_iter().collect::<Vec<_>>())?;

    progress(Working(&format!(
        "проверяем связь ({} серверов Google параллельно)",
        host_candidates.len()
    )));
    let verified = run_parallel_ordered(&host_candidates, |(host, candidates)| {
        verify_host_outcome(host, candidates, policy)
    });

    let mut ranked = Vec::new();
    let mut failures = Vec::new();
    let mut tried = HashMap::new();
    for ((host, candidates), (outcome, detail)) in host_candidates.into_iter().zip(verified) {
        progress(Detail(&detail));
        match outcome {
            Ok(row) => ranked.push(row),
            Err(failure) => failures.push(failure),
        }
        tried.insert(host, candidates);
    }

    // DoH answers and relays occasionally fail for a moment. Give each failed
    // host one more attempt with a fresh DNS answer before rejecting setup.
    if !failures.is_empty() {
        progress(Working(&format!(
            "повторим проверку через {} с",
            RETRY_DELAY.as_secs()
        )));
        std::thread::sleep(RETRY_DELAY);
        progress(Working("повторно ищем адреса для неудавшихся серверов"));
        let fresh_by_host = run_parallel_ordered(&failures, |failure| {
            resolvers::candidate_addrs(&failure.host, if_index).unwrap_or_default()
        });
        let mut retry_inputs = Vec::with_capacity(failures.len());
        let mut new_routes = std::collections::BTreeSet::new();
        for (failure, fresh_raw) in failures.into_iter().zip(fresh_by_host) {
            let known = tried.remove(&failure.host).unwrap_or_default();
            let fresh: Vec<_> = fresh_raw
                .into_iter()
                .filter(|ip| {
                    address_allowed_for_ranking(*ip, address_routed_via_vpn) && !known.contains(ip)
                })
                .collect();
            new_routes.extend(fresh.iter().filter_map(|ip| match ip {
                IpAddr::V4(ip) => Some(*ip),
                _ => None,
            }));
            let candidates: Vec<_> = known.into_iter().chain(fresh).take(32).collect();
            retry_inputs.push((failure, candidates));
        }
        let route_error = if !new_routes.is_empty() {
            prepare_routes(&new_routes.into_iter().collect::<Vec<_>>()).err()
        } else {
            None
        };
        if let Some(error) = route_error {
            for (failure, _) in &retry_inputs {
                progress(Detail(&format!(
                    "– {} · маршруты для повтора: {error}",
                    failure.host
                )));
            }
            failures = retry_inputs.into_iter().map(|(f, _)| f).collect();
        } else {
            progress(Working("повторно проверяем связь"));
            let retry_outcomes = run_parallel_ordered(&retry_inputs, |(failure, candidates)| {
                verify_host_outcome(&failure.host, candidates, policy)
            });
            let mut remaining = Vec::new();
            for ((_, _), (outcome, detail)) in retry_inputs.into_iter().zip(retry_outcomes) {
                progress(Detail(&detail));
                match outcome {
                    Ok(row) => ranked.push(row),
                    Err(failure) => remaining.push(failure),
                }
            }
            failures = remaining;
        }
    }

    // Preserve deterministic NRPT_AGENT host ordering even when retries recovered some hosts.
    ranked.sort_by_key(|row| {
        NRPT_AGENT
            .iter()
            .position(|name| *name == row.host)
            .unwrap_or(usize::MAX)
    });
    failures.sort_by_key(|failure| {
        NRPT_AGENT
            .iter()
            .position(|name| *name == failure.host)
            .unwrap_or(usize::MAX)
    });

    providers_silent_error(any_provider_answered, &failures)?;
    Ok(Discovery { ranked, failures })
}

/// No DNS provider answered for any Agent host and some hosts have no route:
/// say so explicitly instead of a generic route failure (#60).
fn providers_silent_error(any_answered: bool, failures: &[HostFailure]) -> Result<(), String> {
    if any_answered || failures.is_empty() {
        return Ok(());
    }
    Err(DOH_UNREACHABLE.into())
}

pub(crate) const DOH_UNREACHABLE: &str =
    "Ни один DNS-провайдер обхода (DoH) не ответил из этой сети, поэтому адреса серверов Google получить не удалось";

const RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(3);

/// Pause once, then verify each failed host one more time. A host that fails
/// again keeps the result of its latest attempt.
#[cfg(test)]
fn retry_failed(
    failures: Vec<HostFailure>,
    pause: impl FnOnce(),
    mut attempt: impl FnMut(HostFailure) -> Result<RankedHost, HostFailure>,
) -> (Vec<RankedHost>, Vec<HostFailure>) {
    if failures.is_empty() {
        return (Vec::new(), failures);
    }
    pause();
    let mut recovered = Vec::new();
    let mut remaining = Vec::new();
    for failure in failures {
        match attempt(failure) {
            Ok(row) => recovered.push(row),
            Err(failure) => remaining.push(failure),
        }
    }
    (recovered, remaining)
}

/// Verify one host's candidates with its SNI and keep the fastest few.
/// Returns the outcome plus the formatted user-visible detail line so callers
/// can verify all hosts in parallel and report results in deterministic order.
fn verify_host_outcome(
    host: &str,
    candidates: &[IpAddr],
    policy: routes::RoutePolicy,
) -> (Result<RankedHost, HostFailure>, String) {
    let attempted = candidates.len();
    #[allow(unused_mut)]
    let (mut ips, mut errors) = resolvers::rank_tls_v4_report(candidates, host);
    #[cfg(windows)]
    let attempted = if ips.is_empty() && policy == routes::RoutePolicy::System {
        let native = system_addresses(host);
        let (native_ips, native_errors) = resolvers::rank_tls_v4_report(&native, host);
        ips = native_ips;
        errors.extend(native_errors);
        attempted + native.len()
    } else {
        attempted
    };
    #[cfg(not(windows))]
    let _ = policy;
    let Some(&(_, fastest)) = ips.first() else {
        let stage = FailureStage::furthest(&errors);
        let detail = format!(
            "– {host} · проверено {attempted}, подходящих адресов нет ({})",
            stage.label()
        );
        return (
            Err(HostFailure {
                host: host.to_owned(),
                attempted,
                stage,
            }),
            detail,
        );
    };
    let detail = format!(
        "✓ {host} · прошли {}/{} · лучший {} мс",
        ips.len(),
        attempted,
        fastest
    );
    ips.truncate(MAX_FALLBACKS);
    (
        Ok(RankedHost {
            host: host.to_owned(),
            ips,
        }),
        detail,
    )
}

#[cfg(windows)]
fn system_addresses(host: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;

    (host, 443)
        .to_socket_addrs()
        .into_iter()
        .flatten()
        .map(|address| address.ip())
        .filter(|address| match address {
            IpAddr::V4(ip) => {
                resolvers::looks_google(address) && super::egress::windows_route_is_vpn(*ip)
            }
            IpAddr::V6(_) => false,
        })
        .take(MAX_FALLBACKS)
        .collect()
}

/// In-memory TTL quarantine for pinned relay IPs that fail transport/TLS or
/// return HTTP >= 500, bounded to at most one full candidate cycle per 30 min
/// so runtime failover never infinite-loops.
#[derive(Clone, Debug, Default)]
pub(super) struct PinQuarantine {
    quarantined: HashMap<(String, Ipv4Addr), Instant>,
    cycles: HashMap<String, (Instant, usize)>,
}

impl PinQuarantine {
    pub(super) fn quarantine_at(&mut self, host: &str, ip: Ipv4Addr, now: Instant) {
        self.quarantined
            .insert((super::route_health::host_name(host), ip), now + QUARANTINE_TTL);
    }

    pub(super) fn is_quarantined_at(&self, host: &str, ip: Ipv4Addr, now: Instant) -> bool {
        self.quarantined
            .get(&(super::route_health::host_name(host), ip))
            .is_some_and(|&until| now < until)
    }

    pub(super) fn prune_at(&mut self, now: Instant) {
        self.quarantined.retain(|_, &mut until| now < until);
        self.cycles
            .retain(|_, &mut (start, _)| now.saturating_duration_since(start) < ROTATION_CYCLE_WINDOW);
    }

    /// True if `host` has not yet completed a full rotation cycle (`candidate_count`
    /// rotations) within `ROTATION_CYCLE_WINDOW`.
    pub(super) fn can_rotate_at(&self, host: &str, candidate_count: usize, now: Instant) -> bool {
        let limit = candidate_count.max(1);
        let key = super::route_health::host_name(host);
        match self.cycles.get(&key) {
            Some(&(start, count)) if now.saturating_duration_since(start) < ROTATION_CYCLE_WINDOW => {
                count < limit
            }
            _ => true,
        }
    }

    pub(super) fn record_rotation_at(&mut self, host: &str, now: Instant) {
        let key = super::route_health::host_name(host);
        match self.cycles.get_mut(&key) {
            Some((start, count))
                if now.saturating_duration_since(*start) < ROTATION_CYCLE_WINDOW =>
            {
                *count = count.saturating_add(1);
            }
            _ => {
                self.cycles.insert(key, (now, 1));
            }
        }
    }

    pub(super) fn clear(&mut self) {
        self.quarantined.clear();
        self.cycles.clear();
    }

    #[allow(dead_code)]
    pub(super) fn clear_host(&mut self, host: &str) {
        let key = super::route_health::host_name(host);
        self.quarantined.retain(|(h, _), _| h != &key);
        self.cycles.remove(&key);
    }
}

static PIN_QUARANTINE: Mutex<Option<PinQuarantine>> = Mutex::new(None);

pub(super) fn clear_pin_quarantine() {
    let mut guard = PIN_QUARANTINE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(quarantine) = guard.as_mut() {
        quarantine.clear();
    }
}

fn with_quarantine<T>(f: impl FnOnce(&mut PinQuarantine) -> T) -> T {
    let mut guard = PIN_QUARANTINE.lock().unwrap_or_else(|e| e.into_inner());
    let quarantine = guard.get_or_insert_with(PinQuarantine::default);
    f(quarantine)
}

/// Promotes `leader` to the front of `ranked` for `host`, keeping prior entries
/// in order (up to `MAX_FALLBACKS`) so fallback and manual cycling remain intact.
fn promote_leader(ranked: &mut Vec<RankedHost>, host: &str, leader: Ipv4Addr, ms: u128) {
    let key = super::route_health::host_name(host);
    if let Some(entry) = ranked
        .iter_mut()
        .find(|row| super::route_health::host_name(&row.host) == key)
    {
        let existing_ms = entry
            .ips
            .iter()
            .find(|(ip, _)| *ip == leader)
            .map(|(_, lat)| *lat)
            .unwrap_or(ms);
        let mut rotated = Vec::with_capacity(entry.ips.len().max(1));
        rotated.push((leader, if ms > 0 { ms } else { existing_ms }));
        if let Some(pos) = entry.ips.iter().position(|(ip, _)| *ip == leader) {
            rotated.extend(entry.ips[pos + 1..].iter().copied());
            rotated.extend(entry.ips[..pos].iter().copied());
        } else {
            rotated.extend(entry.ips.iter().copied());
        }
        rotated.truncate(MAX_FALLBACKS);
        entry.ips = rotated;
    } else {
        ranked.push(RankedHost {
            host: key,
            ips: vec![(leader, ms)],
        });
    }
}

/// Returns candidate IPs for manual rotation in deterministic cyclic order
/// starting immediately after `current`, never including `current`.
fn cycle_candidates(ranked_ips: &[Ipv4Addr], current: Ipv4Addr) -> Vec<Ipv4Addr> {
    if ranked_ips.is_empty() {
        return Vec::new();
    }
    let start = ranked_ips
        .iter()
        .position(|&ip| ip == current)
        .map(|pos| (pos + 1) % ranked_ips.len())
        .unwrap_or(0);
    let mut out = Vec::with_capacity(ranked_ips.len());
    for offset in 0..ranked_ips.len() {
        let ip = ranked_ips[(start + offset) % ranked_ips.len()];
        if ip != current && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Cross-platform runtime health check and transport/5xx failover for active
/// pinned relays (Windows, macOS, Linux). Checks each pinned host via TLS/HTTP,
/// quarantines failed IPs (20 min TTL, bounded to 1 full cycle per 30 min), and
/// rotates to the next healthy candidate in `proxy_rank.conf` (or fresh DNS).
pub(super) fn refresh_active_pins(still_current: impl FnOnce() -> bool) -> Result<bool, String> {
    let (owned_hosts, mut ranked, policy) = {
        let _configuration = super::configuration_lock()?;
        (
            super::hosts::owned_entries()?,
            load(),
            relay::load_route_policy()?,
        )
    };
    let use_hosts = !owned_hosts.is_empty();
    let current = if use_hosts {
        owned_hosts.clone()
    } else {
        leader_addresses_from(&ranked)
    };
    if current.is_empty() {
        return Ok(true);
    }

    let now = Instant::now();
    let snapshot_quarantine = with_quarantine(|q| {
        q.prune_at(now);
        q.clone()
    });
    let if_index = match policy {
        routes::RoutePolicy::Physical => relay::load_if_index(),
        #[cfg(any(windows, target_os = "macos"))]
        routes::RoutePolicy::System => 0,
    };

    enum PinCheck {
        Healthy,
        Rotated {
            new_ip: Ipv4Addr,
            ms: u128,
            reason: String,
        },
        CycleExhausted {
            reason: String,
        },
        NoReplacement {
            reason: String,
        },
    }

    let checks = run_parallel_ordered(&current, |(host, ip)| {
        let probe = if is_known_ru_relay_ip(IpAddr::V4(*ip)) {
            Err("известный геоблокированный RU-релей".to_owned())
        } else {
            super::health::probe_ip((*ip, 443).into(), host)
        };
        match probe {
            Ok(_) => PinCheck::Healthy,
            Err(reason) => {
                let candidate_count = ranked
                    .iter()
                    .find(|entry| entry.host == *host)
                    .map(|entry| entry.ips.len())
                    .unwrap_or(1);
                if !snapshot_quarantine.can_rotate_at(host, candidate_count, now) {
                    return PinCheck::CycleExhausted { reason };
                }
                match replacement_pin(
                    host,
                    *ip,
                    &ranked,
                    policy,
                    if_index,
                    &snapshot_quarantine,
                    now,
                ) {
                    Some((new_ip, ms)) => PinCheck::Rotated { new_ip, ms, reason },
                    None => PinCheck::NoReplacement { reason },
                }
            }
        }
    });

    let mut all_reachable = true;
    let mut next = Vec::with_capacity(current.len());
    let mut rotated_events: Vec<(String, Ipv4Addr, Ipv4Addr, u128, String)> = Vec::new();
    let mut quarantined_ips: Vec<(String, Ipv4Addr)> = Vec::new();
    for ((host, ip), outcome) in current.iter().zip(checks) {
        match outcome {
            PinCheck::Healthy => next.push((host.clone(), *ip)),
            PinCheck::Rotated { new_ip, ms, reason } => {
                quarantined_ips.push((host.clone(), *ip));
                rotated_events.push((host.clone(), *ip, new_ip, ms, reason));
                next.push((host.clone(), new_ip));
            }
            PinCheck::CycleExhausted { reason } => {
                all_reachable = false;
                quarantined_ips.push((host.clone(), *ip));
                relay::log_event(&format!(
                    "Ротация релея для {host} ({ip}) приостановлена: пройден полный круг кандидатов за 30 мин ({reason})"
                ));
                next.push((host.clone(), *ip));
            }
            PinCheck::NoReplacement { reason } => {
                all_reachable = false;
                quarantined_ips.push((host.clone(), *ip));
                relay::log_event(&format!(
                    "Релей для {host} ({ip}) не ответил ({reason}), здоровый резерв не найден"
                ));
                next.push((host.clone(), *ip));
            }
        }
    }

    if !quarantined_ips.is_empty() {
        let mark_at = Instant::now();
        with_quarantine(|q| {
            for (host, ip) in &quarantined_ips {
                q.quarantine_at(host, *ip, mark_at);
            }
        });
    }

    if rotated_events.is_empty() {
        return Ok(all_reachable);
    }

    let _configuration = super::configuration_lock()?;
    if !still_current() || relay::load_route_policy()? != policy {
        return Ok(false);
    }
    if use_hosts {
        if super::hosts::owned_entries()? != owned_hosts {
            return Ok(false);
        }
    } else if load() != ranked {
        return Ok(false);
    }

    let new_ips: Vec<Ipv4Addr> = rotated_events
        .iter()
        .map(|(_, _, new_ip, _, _)| *new_ip)
        .collect();
    if policy == routes::RoutePolicy::Physical {
        routes::sync_physical_hosts(&new_ips)?;
    }
    for (host, _, new_ip, ms, _) in &rotated_events {
        promote_leader(&mut ranked, host, *new_ip, *ms);
    }
    save(&ranked)?;
    if use_hosts && next != current {
        write_hosts_entries(&next)?;
    }
    relay::invalidate_pin_cache();
    let _ = super::flush_dns_cache();

    let rotated_at = Instant::now();
    with_quarantine(|q| {
        for (host, _, _, _, _) in &rotated_events {
            q.record_rotation_at(host, rotated_at);
        }
    });
    for (host, old_ip, new_ip, _, reason) in rotated_events {
        relay::log_event(&format!(
            "Релей для {host} переключён: {old_ip} → {new_ip} ({reason})"
        ));
    }
    Ok(all_reachable)
}

/// Manually rotates every active Agent host to the next healthy alternate IP
/// in `proxy_rank.conf` (falling back to fresh DNS candidates when needed).
#[allow(dead_code)]
pub(super) fn rotate_active_pins() -> Result<relay::RelayRotationReport, String> {
    let _configuration = super::configuration_lock()?;
    let owned_hosts = super::hosts::owned_entries()?;
    let mut ranked = load();
    let policy = relay::load_route_policy()?;
    let use_hosts = !owned_hosts.is_empty();
    let current = if use_hosts {
        owned_hosts.clone()
    } else {
        leader_addresses_from(&ranked)
    };
    if current.is_empty() {
        return Err(
            "Нет активных адресов релея для переключения — сначала включите обход".into(),
        );
    }
    let if_index = match policy {
        routes::RoutePolicy::Physical => relay::load_if_index(),
        #[cfg(any(windows, target_os = "macos"))]
        routes::RoutePolicy::System => 0,
    };

    let selections = run_parallel_ordered(&current, |(host, active_ip)| {
        let saved_ips: Vec<Ipv4Addr> = ranked
            .iter()
            .find(|entry| entry.host == *host)
            .map(|entry| entry.ips.iter().map(|&(ip, _)| ip).collect())
            .unwrap_or_default();
        let rotated_saved: Vec<Ipv4Addr> = cycle_candidates(&saved_ips, *active_ip)
            .into_iter()
            .filter(|ip| address_allowed_for_ranking(IpAddr::V4(*ip), address_routed_via_vpn))
            .collect();
        if !rotated_saved.is_empty() {
            let addrs: Vec<IpAddr> = rotated_saved.iter().copied().map(IpAddr::V4).collect();
            let healthy = resolvers::rank_tls_v4(&addrs, host);
            // Respect deterministic cyclic order so repeated clicks cycle [A -> B -> C -> A].
            if let Some((next_ip, ms)) = rotated_saved.iter().find_map(|candidate| {
                healthy
                    .iter()
                    .find(|(ok_ip, _)| ok_ip == candidate)
                    .copied()
            }) {
                return Some((next_ip, ms));
            }
        }
        let mut seen = HashSet::from([IpAddr::V4(*active_ip)]);
        for ip in &saved_ips {
            seen.insert(IpAddr::V4(*ip));
        }
        let fresh: Vec<IpAddr> = resolvers::candidate_addrs(host, if_index)
            .unwrap_or_default()
            .into_iter()
            .filter(|ip| address_allowed_for_ranking(*ip, address_routed_via_vpn))
            .filter(|ip| seen.insert(*ip))
            .take(12)
            .collect();
        if !fresh.is_empty() {
            if let Some(&(next_ip, ms)) = resolvers::rank_tls_v4(&fresh, host).first() {
                return Some((next_ip, ms));
            }
        }
        None
    });

    let mut report = relay::RelayRotationReport::default();
    let mut next_hosts = Vec::with_capacity(current.len());
    let mut new_ips = Vec::new();
    for ((host, old_ip), selected) in current.into_iter().zip(selections) {
        if let Some((new_ip, ms)) = selected {
            promote_leader(&mut ranked, &host, new_ip, ms);
            new_ips.push(new_ip);
            next_hosts.push((host.clone(), new_ip));
            report.rotated.push(relay::RelayRotation {
                host,
                previous: old_ip,
                current: new_ip,
            });
        } else {
            next_hosts.push((host.clone(), old_ip));
            report.unchanged.push((host, old_ip));
        }
    }

    if !report.rotated.is_empty() {
        if policy == routes::RoutePolicy::Physical {
            routes::sync_physical_hosts(&new_ips)?;
        }
        save(&ranked)?;
        if use_hosts {
            write_hosts_entries(&next_hosts)?;
        }
        with_quarantine(|q| {
            for item in &report.rotated {
                q.clear_host(&item.host);
            }
        });
        relay::invalidate_pin_cache();
        resolvers::invalidate_network_caches();
        let _ = super::flush_dns_cache();
        let summary: Vec<String> = report
            .rotated
            .iter()
            .map(|r| format!("{} ({} → {})", r.host, r.previous, r.current))
            .collect();
        relay::log_event(&format!(
            "Ручная ротация релея выполнена: {}",
            summary.join(", ")
        ));
    }

    Ok(report)
}

fn replacement_pin(
    host: &str,
    current: Ipv4Addr,
    ranked: &[RankedHost],
    policy: routes::RoutePolicy,
    if_index: u32,
    quarantine: &PinQuarantine,
    now: Instant,
) -> Option<(Ipv4Addr, u128)> {
    let saved_ips: Vec<Ipv4Addr> = ranked
        .iter()
        .find(|entry| entry.host == host)
        .map(|entry| entry.ips.iter().map(|&(ip, _)| ip).collect())
        .unwrap_or_default();
    let known = cycle_candidates(&saved_ips, current)
        .into_iter()
        .filter(|ip| !quarantine.is_quarantined_at(host, *ip, now))
        .map(IpAddr::V4);
    let fresh = resolvers::candidate_addrs(host, if_index).unwrap_or_default();
    let mut seen = HashSet::from([IpAddr::V4(current)]);
    let candidates: Vec<_> = known
        .chain(fresh)
        .filter(|ip| match ip {
            IpAddr::V4(v4) => !quarantine.is_quarantined_at(host, *v4, now),
            IpAddr::V6(_) => false,
        })
        .filter(|ip| address_allowed_for_ranking(*ip, address_routed_via_vpn))
        .filter(|ip| seen.insert(*ip))
        .take(12)
        .collect();

    let found = resolvers::rank_tls_v4(&candidates, host).first().copied();
    #[cfg(windows)]
    if found.is_none() && policy == routes::RoutePolicy::System {
        let native: Vec<_> = system_addresses(host)
            .into_iter()
            .filter(|ip| match ip {
                IpAddr::V4(v4) => !quarantine.is_quarantined_at(host, *v4, now),
                IpAddr::V6(_) => false,
            })
            .filter(|ip| seen.insert(*ip))
            .collect();
        return resolvers::rank_tls_v4(&native, host).first().copied();
    }
    #[cfg(not(windows))]
    let _ = policy;
    found
}

#[cfg(test)]
fn recover_pin(
    current: Ipv4Addr,
    still_works: bool,
    verified_replacement: impl FnOnce() -> Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    if still_works {
        Some(current)
    } else {
        verified_replacement()
    }
}

#[cfg(not(windows))]
pub(super) fn apply_ranked(
    ranked: &[RankedHost],
    skip_primary: bool,
    policy: routes::RoutePolicy,
) -> Result<(), String> {
    apply_complete_ranking(ranked, skip_primary, || {
        if policy == routes::RoutePolicy::Physical {
            routes::sync_physical_hosts(&ranked_ips(ranked))?;
        }
        save(ranked)?;
        apply_hosts(ranked)
    })
}

/// Persists routes and ranking without touching `hosts`, so callers can
/// evaluate whether NRPT + relay can safely absorb a `hosts` permission denial.
#[cfg(windows)]
pub(super) fn save_ranked_without_hosts(
    ranked: &[RankedHost],
    skip_primary: bool,
    policy: routes::RoutePolicy,
) -> Result<(), String> {
    apply_complete_ranking(ranked, skip_primary, || {
        if policy == routes::RoutePolicy::Physical {
            routes::sync_physical_hosts(&ranked_ips(ranked))?;
        }
        save(ranked)
    })
}

#[cfg(windows)]
pub(super) fn apply_ranked_hosts(ranked: &[RankedHost]) -> Result<(), String> {
    apply_hosts(ranked)
}

// An incomplete scan must never replace a previously working hosts block or
// ranking. In particular, a reachable native endpoint cannot stand in for the
// daily endpoint that is configured in the application.
//
// The regular Cloud Code endpoint may be missing when `primary_optional`: the
// caller switches every client that would use it to daily right after setup.
// Returns whether the regular endpoint is skipped.
pub(super) fn check_agent_routes(
    ranked: &[RankedHost],
    failures: &[HostFailure],
    primary_optional: bool,
) -> Result<bool, String> {
    let missing: Vec<_> = NRPT_AGENT
        .iter()
        .filter(|host| {
            let mut rows = ranked
                .iter()
                .filter(|row| super::route_health::host_name(&row.host) == **host);
            !matches!(rows.next(), Some(row) if !row.ips.is_empty()) || rows.next().is_some()
        })
        .copied()
        .collect();
    if missing.is_empty() {
        return Ok(false);
    }
    let only_primary_absent = missing == [PRIMARY_CLOUD_CODE]
        && !ranked
            .iter()
            .any(|row| super::route_health::host_name(&row.host) == PRIMARY_CLOUD_CODE);
    if only_primary_absent && primary_optional {
        return Ok(true);
    }
    let mut error = route_failure_message(&missing, failures);
    if only_primary_absent {
        error.push_str(
            ". Daily доступен, но найденные Antigravity App или CLI на этой системе не переключаются на него автоматически",
        );
    }
    error.push_str(". Прежние hosts и рейтинг сохранены");
    Err(error)
}

fn route_failure_message(missing: &[&str], failures: &[HostFailure]) -> String {
    let mut reasons = Vec::new();
    let mut advice: Vec<&str> = Vec::new();
    for host in missing {
        match failures.iter().find(|failure| failure.host == *host) {
            Some(failure) => {
                reasons.push(format!(
                    "{host} — {} (проверено адресов: {})",
                    failure.stage.label(),
                    failure.attempted
                ));
                if !advice.contains(&failure.stage.advice()) {
                    advice.push(failure.stage.advice());
                }
            }
            None => reasons.push(format!("{host} — нет однозначного проверенного маршрута")),
        }
    }
    let mut message = format!("Не удалось подобрать маршрут: {}", reasons.join("; "));
    for line in advice {
        message.push_str(". ");
        message.push_str(line);
    }
    message
}

fn apply_complete_ranking(
    ranked: &[RankedHost],
    skip_primary: bool,
    apply: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    check_agent_routes(ranked, &[], skip_primary)?;
    apply()
}

pub fn format_notes(ranked: &[RankedHost]) -> Vec<String> {
    ranked
        .iter()
        .map(|h| {
            let list = h
                .ips
                .iter()
                .map(|(ip, ms)| format!("{ip} {ms}мс"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{} → {}", h.host, list)
        })
        .collect()
}

fn ranked_ips(ranked: &[RankedHost]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for h in ranked {
        for (ip, _) in &h.ips {
            if !out.contains(ip) {
                out.push(*ip);
            }
        }
    }
    out
}

fn apply_hosts(ranked: &[RankedHost]) -> Result<(), String> {
    let mut entries: Vec<(String, Ipv4Addr)> = Vec::new();
    for h in ranked {
        // Pin ONLY the single fastest leader IP for each host into hosts file.
        // This prevents Windows getaddrinfo and Electron Happy Eyeballs from attempting
        // slower fallback IPs and causing 1-3s connection stalling.
        if let Some((best_ip, _)) = h.ips.first() {
            entries.push((h.host.clone(), *best_ip));
        }
    }
    if !entries.is_empty() {
        write_hosts_entries(&entries)?;
    }
    Ok(())
}

fn save(ranked: &[RankedHost]) -> Result<(), String> {
    let dir = relay::log_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut out = format!("# antigravity-proxy-rank 1\n# ts={ts}\n");
    for h in ranked {
        for (ip, ms) in &h.ips {
            out.push_str(&format!("{} {} {}\n", h.host, ip, ms));
        }
    }
    crate::system::fs_utils::robust_write_file(&rank_path(), out.as_bytes())
}

fn load() -> Vec<RankedHost> {
    load_from(&rank_path(), address_routed_via_vpn)
}

fn load_from(path: &std::path::Path, is_vpn_route: impl Fn(Ipv4Addr) -> bool) -> Vec<RankedHost> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    parse_ranked(&text, is_vpn_route)
}

fn parse_ranked(text: &str, is_vpn_route: impl Fn(Ipv4Addr) -> bool) -> Vec<RankedHost> {
    let mut ranked: Vec<RankedHost> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(host) = parts.next() else { continue };
        let Some(ip) = parts.next().and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
            continue;
        };
        if !address_allowed_for_ranking(IpAddr::V4(ip), &is_vpn_route) {
            continue;
        }
        let ms = parts
            .next()
            .and_then(|s| s.parse::<u128>().ok())
            .unwrap_or(0);
        if let Some(existing) = ranked.iter_mut().find(|h| h.host == host) {
            if !existing.ips.iter().any(|(x, _)| *x == ip) {
                existing.ips.push((ip, ms));
            }
        } else {
            ranked.push(RankedHost {
                host: host.to_string(),
                ips: vec![(ip, ms)],
            });
        }
    }
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_google_ips_are_rejected_without_vpn_route_and_allowed_through_split_tunnel() {
        let google: IpAddr = "172.217.114.4".parse().unwrap();
        let proxy: IpAddr = "45.131.64.204".parse().unwrap();
        let ipv6: IpAddr = "2001:4860:4860::8888".parse().unwrap();

        assert!(!address_allowed_for_ranking(google, |_| false));
        assert!(address_allowed_for_ranking(google, |ip| ip == Ipv4Addr::new(172, 217, 114, 4)));
        assert!(!address_allowed_for_ranking(google, |ip| ip == Ipv4Addr::new(1, 1, 1, 1)));
        assert!(address_allowed_for_ranking(proxy, |_| false));
        assert!(!address_allowed_for_ranking(ipv6, |_| true));

        let stale = "# antigravity-proxy-rank 1\ncloudcode-pa.googleapis.com 172.217.114.4 183\ncloudcode-pa.googleapis.com 45.131.64.204 220\n";
        let without_vpn = parse_ranked(stale, |_| false);
        assert_eq!(without_vpn.len(), 1);
        assert_eq!(
            without_vpn[0].ips,
            vec![(Ipv4Addr::new(45, 131, 64, 204), 220)]
        );
        let with_split_vpn = parse_ranked(stale, |ip| ip == Ipv4Addr::new(172, 217, 114, 4));
        assert_eq!(with_split_vpn[0].ips.len(), 2);
    }

    #[test]
    fn known_ru_relay_ips_are_rejected_and_dropped_from_existing_rank_file() {
        use crate::net::provider::KNOWN_RU_RELAY_IPS;

        assert!(
            KNOWN_RU_RELAY_IPS.contains(&"31.31.207.68"),
            "expected 31.31.207.68 in KNOWN_RU_RELAY_IPS"
        );
        for &raw in KNOWN_RU_RELAY_IPS {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                !address_allowed_for_ranking(ip, |_| false),
                "KNOWN_RU_RELAY_IPS entry {raw} must be rejected without VPN"
            );
            assert!(
                !address_allowed_for_ranking(ip, |_| true),
                "KNOWN_RU_RELAY_IPS entry {raw} must be rejected even with VPN"
            );
        }

        let poisoned = concat!(
            "# antigravity-proxy-rank 1\n",
            "# ts=1770000000\n",
            "daily-cloudcode-pa.googleapis.com 31.31.207.68 42\n",
            "daily-cloudcode-pa.googleapis.com 152.228.98.30 55\n",
            "daily-cloudcode-pa.googleapis.com 45.131.64.204 120\n",
            "cloudcode-pa.googleapis.com 31.31.207.68 41\n",
            "cloudcode-pa.googleapis.com 193.233.112.67 49\n",
            "aicode.googleapis.com 159.194.200.33 60\n",
            "aicode.googleapis.com 5.175.161.3 130\n",
        );

        let parsed = parse_ranked(poisoned, |_| false);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].host, "daily-cloudcode-pa.googleapis.com");
        assert_eq!(parsed[0].ips, vec![(Ipv4Addr::new(45, 131, 64, 204), 120)]);
        assert_eq!(parsed[1].host, "aicode.googleapis.com");
        assert_eq!(parsed[1].ips, vec![(Ipv4Addr::new(5, 175, 161, 3), 130)]);

        // Also verify file-backed loading drops poisoned entries even when VPN routing is active.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy_rank.conf");
        fs::write(&path, poisoned).unwrap();
        let loaded = load_from(&path, |_| true);
        assert_eq!(loaded, parsed);
        assert!(!loaded
            .iter()
            .flat_map(|h| h.ips.iter().map(|(ip, _)| *ip))
            .any(|ip| is_known_ru_relay_ip(IpAddr::V4(ip))));
    }

    #[test]
    fn network_change_keeps_working_pins_and_only_accepts_verified_replacements() {
        let active = Ipv4Addr::new(192, 0, 2, 4);
        let alternate = Ipv4Addr::new(192, 0, 2, 5);
        assert_eq!(
            recover_pin(active, true, || panic!("working pin should be kept")),
            Some(active)
        );
        assert_eq!(
            recover_pin(active, false, || Some(alternate)),
            Some(alternate)
        );
        assert_eq!(
            recover_pin(active, false, || None).unwrap_or(active),
            active
        );
    }

    #[test]
    fn silent_dns_providers_are_reported_only_when_a_route_is_missing() {
        let failure = || HostFailure {
            host: PRIMARY_CLOUD_CODE.into(),
            attempted: 0,
            stage: FailureStage::NoAddresses,
        };
        assert_eq!(
            providers_silent_error(false, &[failure()]).unwrap_err(),
            DOH_UNREACHABLE
        );
        // Previous ranks or proxy seeds still verified every host: no error.
        assert!(providers_silent_error(false, &[]).is_ok());
        // A provider answered: the usual route failure explains the problem.
        assert!(providers_silent_error(true, &[failure()]).is_ok());
    }

    #[test]
    fn geohide_proxy_seeds_follow_its_doh_endpoint_independently_of_udp() {
        let mut config = super::super::config::Config::default();
        let default_pool = resolver_pool::from_config(&config).unwrap();
        assert!(default_pool
            .iter()
            .all(|provider| provider.udp_addresses().is_empty()));
        assert!(
            geohide_proxy_seeds(&default_pool).is_empty(),
            "v3 defaults must not inject GeoHide proxy seeds"
        );

        config.doh.push(super::super::config::DohProvider {
            name: "eu.geohide.ru".into(),
            url: GEOHIDE_EU_DOH.into(),
            bootstrap: vec!["217.60.245.219".parse().unwrap()],
        });
        let with_geohide = resolver_pool::from_config(&config).unwrap();
        let seeds = geohide_proxy_seeds(&with_geohide);
        assert!(seeds.contains(&"5.175.161.3"));
        assert!(seeds.contains(&"5.175.161.40"));
        for ru_relay in crate::net::provider::KNOWN_RU_RELAY_IPS {
            assert!(
                !seeds.contains(ru_relay),
                "GEOHIDE_PROXY_V4 must not seed RU relay {ru_relay}"
            );
        }

        config.disabled_providers.push("eu.geohide.ru".into());
        assert!(geohide_proxy_seeds(&resolver_pool::from_config(&config).unwrap()).is_empty());
    }

    fn complete_ranking() -> Vec<RankedHost> {
        NRPT_AGENT
            .iter()
            .enumerate()
            .map(|(index, host)| RankedHost {
                host: (*host).into(),
                ips: vec![(Ipv4Addr::new(192, 0, 2, index as u8 + 1), 10)],
            })
            .collect()
    }

    #[test]
    fn incomplete_scan_preserves_previous_hosts_and_ranking_before_any_write() {
        let directory = tempfile::tempdir().unwrap();
        let hosts = directory.path().join("hosts");
        let rank = directory.path().join("proxy_rank.conf");
        fs::write(&hosts, b"previous working hosts").unwrap();
        fs::write(&rank, b"previous working ranking").unwrap();
        for missing in 0..NRPT_AGENT.len() {
            let mut ranked = complete_ranking();
            ranked.remove(missing);
            let error = apply_complete_ranking(&ranked, false, || {
                fs::write(&rank, b"replacement").unwrap();
                fs::write(&hosts, b"replacement").unwrap();
                Ok(())
            })
            .unwrap_err();
            assert!(error.contains(NRPT_AGENT[missing]), "{error}");
            assert_eq!(fs::read(&rank).unwrap(), b"previous working ranking");
            assert_eq!(fs::read(&hosts).unwrap(), b"previous working hosts");
        }
    }

    #[test]
    fn every_agent_needs_one_nonempty_route_and_complete_scans_can_be_applied() {
        let ranked = complete_ranking();
        for index in 0..ranked.len() {
            let mut empty = ranked.clone();
            empty[index].ips.clear();
            assert!(check_agent_routes(&empty, &[], true).is_err());
            let mut duplicate = ranked.clone();
            duplicate.push(ranked[index].clone());
            assert!(check_agent_routes(&duplicate, &[], true).is_err());
        }
        assert!(check_agent_routes(&[], &[], true).is_err());
        let mut applied = false;
        apply_complete_ranking(&ranked, false, || {
            applied = true;
            Ok(())
        })
        .unwrap();
        assert!(applied);
    }

    #[test]
    fn missing_primary_route_is_skipped_only_when_clients_can_switch_to_daily() {
        let mut ranked = complete_ranking();
        ranked.retain(|row| row.host != PRIMARY_CLOUD_CODE);
        let error = check_agent_routes(&ranked, &[], false).unwrap_err();
        assert!(error.contains(PRIMARY_CLOUD_CODE), "{error}");
        assert!(error.contains("Daily доступен"), "{error}");
        let skip_primary = check_agent_routes(&ranked, &[], true).unwrap();
        assert!(skip_primary);
        let mut applied = false;
        apply_complete_ranking(&ranked, skip_primary, || {
            applied = true;
            Ok(())
        })
        .unwrap();
        assert!(applied);
    }

    #[test]
    fn failed_hosts_get_exactly_one_retry_after_a_single_pause() {
        let failure = |host: &str, stage| HostFailure {
            host: host.into(),
            attempted: 4,
            stage,
        };

        let mut paused = false;
        let (recovered, remaining) =
            retry_failed(Vec::new(), || paused = true, |_| panic!("nothing to retry"));
        assert!(!paused && recovered.is_empty() && remaining.is_empty());

        let mut pauses = 0;
        let mut attempts = Vec::new();
        let (recovered, remaining) = retry_failed(
            vec![
                failure("a.example", FailureStage::Tcp),
                failure("b.example", FailureStage::Tls),
            ],
            || pauses += 1,
            |failure| {
                attempts.push(failure.host.clone());
                if failure.host == "a.example" {
                    Ok(RankedHost {
                        host: failure.host,
                        ips: vec![(Ipv4Addr::new(192, 0, 2, 1), 30)],
                    })
                } else {
                    Err(HostFailure {
                        stage: FailureStage::Http,
                        ..failure
                    })
                }
            },
        );
        assert_eq!(pauses, 1);
        assert_eq!(attempts, ["a.example", "b.example"]);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].host, "a.example");
        assert_eq!(remaining, [failure("b.example", FailureStage::Http)]);
    }

    #[test]
    fn probe_errors_are_classified_by_the_furthest_stage_reached() {
        use FailureStage::*;
        for (error, stage) in [
            ("TCP: connection timed out", Tcp),
            ("TCP/TLS/HTTP: общий срок проверки истёк", Tcp),
            ("TLS: общий срок проверки истёк", Tls),
            (
                "TLS/certificate: connection reset by peer (os error 10054)",
                Tls,
            ),
            ("TLS/certificate: certificate verify failed", Certificate),
            (
                "TLS/certificate: Цепочка сертификатов выпущена центром, не имеющим доверия",
                Certificate,
            ),
            ("HTTP 502", Http),
            ("HTTP header: EOF", Http),
        ] {
            assert_eq!(FailureStage::classify(error), stage, "{error}");
        }
        assert_eq!(FailureStage::furthest(&[]), NoAddresses);
        let mixed = [
            "TCP: timed out".to_string(),
            "TLS: общий срок проверки истёк".into(),
        ];
        assert_eq!(FailureStage::furthest(&mixed), Tls);
    }

    #[test]
    fn route_errors_explain_each_failed_host_and_give_advice_once() {
        let mut ranked = complete_ranking();
        let daily = super::super::provider::DAILY_CLOUD_CODE;
        ranked.retain(|row| row.host != PRIMARY_CLOUD_CODE && row.host != daily);
        let failures = [
            HostFailure {
                host: PRIMARY_CLOUD_CODE.into(),
                attempted: 7,
                stage: FailureStage::Tls,
            },
            HostFailure {
                host: daily.into(),
                attempted: 5,
                stage: FailureStage::Tls,
            },
        ];
        let error = check_agent_routes(&ranked, &failures, true).unwrap_err();
        assert!(error.contains(&format!(
            "{PRIMARY_CLOUD_CODE} — обрыв TLS (проверено адресов: 7)"
        )));
        assert!(error.contains(&format!("{daily} — обрыв TLS (проверено адресов: 5)")));
        assert_eq!(
            error.matches(FailureStage::Tls.advice()).count(),
            1,
            "{error}"
        );
        assert!(!error.contains("Daily доступен"), "{error}");
        assert!(
            error.ends_with("Прежние hosts и рейтинг сохранены"),
            "{error}"
        );
    }

    #[test]
    fn missing_daily_route_never_changes_working_pins_even_when_daily_is_configured() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        let rank = dir.path().join("proxy_rank.conf");
        fs::write(&hosts, b"original hosts").unwrap();
        fs::write(&rank, b"original ranking").unwrap();
        let mut ranked = complete_ranking();
        let daily = super::super::provider::DAILY_CLOUD_CODE;
        ranked.retain(|row| row.host != daily);
        let error = apply_complete_ranking(&ranked, true, || {
            fs::write(&hosts, b"new hosts").unwrap();
            fs::write(&rank, b"new ranking").unwrap();
            Ok(())
        })
        .unwrap_err();
        assert!(error.contains(daily));
        assert_eq!(fs::read(hosts).unwrap(), b"original hosts");
        assert_eq!(fs::read(rank).unwrap(), b"original ranking");
    }

    #[test]
    fn parallel_discovery_runs_concurrently_and_preserves_deterministic_order() {
        let items = [
            ("host-a", 120u64),
            ("host-b", 20),
            ("host-c", 80),
            ("host-d", 10),
        ];
        // Count overlapping workers instead of timing the run: a wall-clock
        // bound is too tight for loaded CI runners (macOS took 227ms against
        // a 220ms limit).
        let active = std::sync::atomic::AtomicUsize::new(0);
        let peak = std::sync::atomic::AtomicUsize::new(0);
        let results = run_parallel_ordered(&items, |&(name, delay_ms)| {
            use std::sync::atomic::Ordering::SeqCst;
            let now = active.fetch_add(1, SeqCst) + 1;
            peak.fetch_max(now, SeqCst);
            std::thread::sleep(Duration::from_millis(delay_ms));
            active.fetch_sub(1, SeqCst);
            name
        });
        // Results keep input order even though host-a finishes last.
        assert_eq!(results, ["host-a", "host-b", "host-c", "host-d"]);
        let peak = peak.into_inner();
        assert!(
            peak >= 2,
            "expected parallel execution, peak workers {peak}"
        );
    }

    #[test]
    fn pin_quarantine_expires_after_ttl_and_bounds_rotations_to_one_cycle_per_30_min() {
        let mut q = PinQuarantine::default();
        let host = "daily-cloudcode-pa.googleapis.com";
        let ip_a = Ipv4Addr::new(45, 131, 64, 204);
        let ip_b = Ipv4Addr::new(5, 175, 161, 3);
        let t0 = Instant::now();

        q.quarantine_at(host, ip_a, t0);
        assert!(q.is_quarantined_at("DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM.", ip_a, t0));
        assert!(q.is_quarantined_at(host, ip_a, t0 + QUARANTINE_TTL - Duration::from_secs(1)));
        assert!(!q.is_quarantined_at(host, ip_a, t0 + QUARANTINE_TTL));
        assert!(!q.is_quarantined_at(host, ip_b, t0));

        // With 3 candidates, at most 3 rotations are permitted within 30 minutes.
        assert!(q.can_rotate_at(host, 3, t0));
        q.record_rotation_at(host, t0);
        assert!(q.can_rotate_at(host, 3, t0 + Duration::from_secs(60)));
        q.record_rotation_at(host, t0 + Duration::from_secs(60));
        assert!(q.can_rotate_at(host, 3, t0 + Duration::from_secs(120)));
        q.record_rotation_at(host, t0 + Duration::from_secs(120));
        assert!(!q.can_rotate_at(host, 3, t0 + Duration::from_secs(180)));

        // After 30-minute window elapses, rotation budget resets cleanly.
        assert!(q.can_rotate_at(host, 3, t0 + ROTATION_CYCLE_WINDOW));
    }

    #[test]
    fn manual_rotation_cycles_ranked_candidates_and_promotes_leader_cleanly() {
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let b = Ipv4Addr::new(192, 0, 2, 2);
        let c = Ipv4Addr::new(192, 0, 2, 3);
        assert_eq!(cycle_candidates(&[a, b, c], a), vec![b, c]);
        assert_eq!(cycle_candidates(&[a, b, c], b), vec![c, a]);
        assert_eq!(cycle_candidates(&[a, b, c], c), vec![a, b]);
        assert!(cycle_candidates(&[a], a).is_empty());

        let mut ranked = vec![RankedHost {
            host: "daily-cloudcode-pa.googleapis.com".into(),
            ips: vec![(a, 120), (b, 180), (c, 220)],
        }];
        promote_leader(&mut ranked, "daily-cloudcode-pa.googleapis.com", b, 190);
        assert_eq!(ranked[0].ips, vec![(b, 190), (c, 220), (a, 120)]);
        promote_leader(&mut ranked, "daily-cloudcode-pa.googleapis.com", c, 210);
        assert_eq!(ranked[0].ips, vec![(c, 210), (a, 120), (b, 190)]);
    }
}
