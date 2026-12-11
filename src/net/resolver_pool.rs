//! One configuration snapshot for both UDP and RFC 8484 exchanges.
use super::{client, config, dns_https};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime},
};

pub const UDP_TIMEOUT: Duration = Duration::from_millis(800);
pub const BUDGET: Duration = Duration::from_millis(2800);
/// Consecutive timeouts/failures before a resolver enters cooldown.
pub const CIRCUIT_BREAKER_THRESHOLD: u32 = 3;
/// Cooldown duration after a resolver trips the circuit breaker.
pub const CIRCUIT_BREAKER_COOLDOWN: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub enum Transport {
    Udp(Vec<Ipv4Addr>),
    Doh(config::DohProvider),
}

#[derive(Clone, Debug)]
pub struct Provider {
    pub name: String,
    pub transport: Transport,
}

impl Provider {
    pub fn kind(&self) -> &'static str {
        match self.transport {
            Transport::Udp(_) => "udp",
            Transport::Doh(_) => "doh",
        }
    }

    pub fn udp_addresses(&self) -> &[Ipv4Addr] {
        match &self.transport {
            Transport::Udp(ips) => ips,
            Transport::Doh(_) => &[],
        }
    }

    pub fn query(&self, query: &[u8], interface: u32) -> Option<(Vec<u8>, Option<Ipv4Addr>)> {
        match &self.transport {
            Transport::Doh(provider) => dns_https::query(provider, query, interface)
                .ok()
                .map(|reply| (reply, None)),
            Transport::Udp(ips) => {
                // One socket for every address of this provider; the first
                // reply with an address wins, an empty one is the fallback.
                let wants_address = matches!(client::question_type(query), Some(1 | 28));
                client::query_servers(
                    query,
                    ips,
                    interface,
                    UDP_TIMEOUT,
                    client::is_successful_response,
                    |reply| !wants_address || !client::answer_addrs(reply).is_empty(),
                )
                .map(|(reply, ip)| (reply, Some(ip)))
            }
        }
    }
}

pub fn from_config(config: &config::Config) -> Result<Vec<Provider>, String> {
    config::validate(config)?;
    let mut providers: Vec<_> = config
        .doh
        .iter()
        .map(|p| Provider {
            name: p.name.clone(),
            transport: Transport::Doh(p.clone()),
        })
        .chain(config.extra_udp.iter().map(|p| Provider {
            name: p.name.clone(),
            transport: Transport::Udp(p.addresses.clone()),
        }))
        .filter(|p| !config.disabled_providers.contains(&p.name))
        .collect();
    providers.sort_by_key(|p| {
        config
            .provider_order
            .iter()
            .position(|name| name == &p.name)
            .unwrap_or(usize::MAX)
    });
    Ok(providers)
}

pub fn load() -> Result<Vec<Provider>, String> {
    from_config(&config::load()?)
}

/// A validated pool and the identity that DNS cache entries are keyed by.
pub struct Snapshot {
    pub providers: Vec<Provider>,
    pub fingerprint: Arc<str>,
}

impl Snapshot {
    pub fn new(providers: Vec<Provider>) -> Self {
        let fingerprint = format!("{providers:?}").into();
        Self {
            providers,
            fingerprint,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let metadata = std::fs::metadata(path).ok()?;
    Some(FileStamp {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

struct CachedSnapshot {
    context: Option<FileStamp>,
    config_path: PathBuf,
    config: Option<FileStamp>,
    snapshot: Arc<Snapshot>,
}

static SNAPSHOT: Mutex<Option<CachedSnapshot>> = Mutex::new(None);

/// The relay resolves every DNS packet through the pool. Reuse the parsed
/// configuration while network.json and the relay context are unchanged: two
/// metadata calls replace two file reads, JSON parsing and validation.
pub fn load_shared() -> Result<Arc<Snapshot>, String> {
    cached_snapshot(&SNAPSHOT, &config::context_path(), config::path, load)
}

fn cached_snapshot(
    cache: &Mutex<Option<CachedSnapshot>>,
    context_path: &Path,
    config_path: impl FnOnce() -> PathBuf,
    load: impl FnOnce() -> Result<Vec<Provider>, String>,
) -> Result<Arc<Snapshot>, String> {
    let context = file_stamp(context_path);
    let mut cached = cache.lock().map_err(|e| e.to_string())?;
    if let Some(entry) = cached.as_ref() {
        if entry.context == context && file_stamp(&entry.config_path) == entry.config {
            return Ok(Arc::clone(&entry.snapshot));
        }
    }
    // Stamps are taken before reading, so a write during the reload is seen
    // as a change by the next lookup instead of hiding behind the cache.
    let config_path = config_path();
    let config_stamp = file_stamp(&config_path);
    let snapshot = Arc::new(Snapshot::new(load()?));
    *cached = Some(CachedSnapshot {
        context,
        config_path,
        config: config_stamp,
        snapshot: Arc::clone(&snapshot),
    });
    Ok(snapshot)
}

pub fn forget_shared() {
    if let Ok(mut cached) = SNAPSHOT.lock() {
        *cached = None;
    }
}

#[derive(Clone, Debug, Default)]
struct BreakerEntry {
    consecutive_failures: u32,
    open_until: Option<Instant>,
}

/// Per-upstream circuit breaker so a dead lead resolver timing out
/// stops stalling every cache miss with `PREFERENCE_GRACE` / full budget timeouts.
#[derive(Debug)]
pub struct CircuitBreaker {
    threshold: u32,
    cooldown: Duration,
    entries: Mutex<HashMap<String, BreakerEntry>>,
}

impl CircuitBreaker {
    pub fn new(threshold: u32, cooldown: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            cooldown,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_open_at(&self, name: &str, now: Instant) -> bool {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(name)
            .and_then(|entry| entry.open_until)
            .is_some_and(|until| now < until)
    }

    pub fn record_success(&self, name: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(name);
    }

    /// Records a timeout/failure for `name`. Returns `true` if the circuit is
    /// open (in cooldown) after this failure.
    pub fn record_failure_at(&self, name: &str, now: Instant) -> bool {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(name.to_string()).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= self.threshold {
            entry.open_until = Some(now + self.cooldown);
            true
        } else {
            false
        }
    }

    pub fn reset(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    /// Indices of providers not currently in cooldown. If every provider in
    /// `providers` is open (e.g. brief offline drop), returns all indices so
    /// recovery is never blocked for the full cooldown window.
    pub fn active_indices_at(&self, providers: &[Provider], now: Instant) -> Vec<usize> {
        let active: Vec<usize> = providers
            .iter()
            .enumerate()
            .filter_map(|(idx, provider)| (!self.is_open_at(&provider.name, now)).then_some(idx))
            .collect();
        if active.is_empty() {
            (0..providers.len()).collect()
        } else {
            active
        }
    }
}

static CIRCUIT_BREAKER: OnceLock<CircuitBreaker> = OnceLock::new();

fn global_breaker() -> &'static CircuitBreaker {
    CIRCUIT_BREAKER
        .get_or_init(|| CircuitBreaker::new(CIRCUIT_BREAKER_THRESHOLD, CIRCUIT_BREAKER_COOLDOWN))
}

#[allow(dead_code)]
pub fn is_provider_in_cooldown(name: &str) -> bool {
    global_breaker().is_open_at(name, Instant::now())
}

pub fn record_provider_success(name: &str) {
    global_breaker().record_success(name);
}

pub fn record_provider_failure(name: &str) -> bool {
    global_breaker().record_failure_at(name, Instant::now())
}

pub fn reset_circuit_breaker() {
    global_breaker().reset();
}

pub fn active_provider_indices(providers: &[Provider]) -> Vec<usize> {
    global_breaker().active_indices_at(providers, Instant::now())
}

#[cfg(windows)]
pub fn bootstrap_v4() -> Result<Vec<Ipv4Addr>, String> {
    Ok(load()?
        .into_iter()
        .flat_map(|p| match p.transport {
            Transport::Udp(_) => vec![],
            Transport::Doh(p) => p
                .bootstrap
                .into_iter()
                .filter_map(|ip| match ip {
                    std::net::IpAddr::V4(ip) => Some(ip),
                    _ => None,
                })
                .collect(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relay_pool_is_reused_until_network_json_or_context_changes() {
        let dir = tempfile::tempdir().unwrap();
        let context = dir.path().join("network-user.json");
        let config_path = dir.path().join("network.json");
        std::fs::write(&context, b"{}").unwrap();
        let cache = Mutex::new(None);
        let loads = std::cell::Cell::new(0);
        let lookup = || {
            cached_snapshot(
                &cache,
                &context,
                || config_path.clone(),
                || {
                    loads.set(loads.get() + 1);
                    from_config(&config::Config::default())
                },
            )
            .unwrap()
        };
        let first = lookup();
        let second = lookup();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(loads.get(), 1);
        std::fs::write(&config_path, b"{\"doh\":[]}").unwrap();
        lookup();
        assert_eq!(loads.get(), 2);
        lookup();
        assert_eq!(loads.get(), 2);
        std::fs::write(&config_path, b"{\"doh\":[], \"extra_udp\":[]}").unwrap();
        lookup();
        assert_eq!(loads.get(), 3);
        std::fs::write(&context, b"{\"directory\":\"x\"}").unwrap();
        lookup();
        assert_eq!(loads.get(), 4);
        assert!(cached_snapshot(
            &cache,
            &context,
            || config_path.clone(),
            || Err("bad".into())
        )
        .is_ok());
        std::fs::remove_file(&config_path).unwrap();
        assert!(cached_snapshot(
            &cache,
            &context,
            || config_path.clone(),
            || Err("bad".into())
        )
        .is_err());
        assert_eq!(loads.get(), 4);
    }
    #[test]
    fn configured_transports_order_and_disabling_are_shared() {
        let mut c = config::Config::default();
        c.extra_udp.push(config::UdpProvider {
            name: "custom".into(),
            addresses: vec!["192.0.2.1".parse().unwrap()],
        });
        c.disabled_providers = vec!["magicdns.ru".into()];
        c.provider_order = vec!["pereval.top".into(), "custom".into()];
        let pool = from_config(&c).unwrap();
        assert_eq!(
            pool.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["pereval.top", "custom"]
        );
        assert!(
            pool[0].udp_addresses().is_empty(),
            "DoH bootstrap is never a UDP nameserver"
        );
        assert_eq!(
            pool[1].udp_addresses(),
            ["192.0.2.1".parse::<Ipv4Addr>().unwrap()]
        );
        c.provider_order.push("missing".into());
        assert!(from_config(&c).is_err());
    }

    #[test]
    fn default_order_puts_pereval_then_magicdns_before_udp_and_respects_provider_order() {
        let mut c = config::Config::default();
        let default_pool = from_config(&c).unwrap();
        assert_eq!(
            default_pool
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["pereval.top", "magicdns.ru"]
        );

        c.extra_udp.push(config::UdpProvider {
            name: "custom-udp".into(),
            addresses: vec!["192.0.2.53".parse().unwrap()],
        });
        let with_udp = from_config(&c).unwrap();
        assert_eq!(
            with_udp.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["pereval.top", "magicdns.ru", "custom-udp"]
        );

        c.provider_order = vec!["magicdns.ru".into()];
        let reordered = from_config(&c).unwrap();
        assert_eq!(
            reordered.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["magicdns.ru", "pereval.top", "custom-udp"]
        );

        c.provider_order = vec!["custom-udp".into()];
        let udp_first = from_config(&c).unwrap();
        assert_eq!(
            udp_first.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["custom-udp", "pereval.top", "magicdns.ru"]
        );
    }

    #[test]
    fn duplicate_provider_names_and_all_disabled_are_invalid() {
        let mut c = config::Config::default();
        c.doh[0].name = c.doh[1].name.clone();
        assert!(from_config(&c).is_err());
        c = config::Config::default();
        c.disabled_providers = from_config(&c)
            .unwrap()
            .iter()
            .map(|p| p.name.clone())
            .collect();
        assert!(from_config(&c).is_err());
        c.disabled_providers.retain(|name| name != "pereval.top");
        let pool = from_config(&c).unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0].kind(), "doh");
    }
    #[test]
    fn configured_doh_endpoint_is_reached_but_untrusted_tls_is_rejected() {
        let (addr, worker) = super::super::health::tests::server(
            b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            Duration::ZERO,
        );
        let mut config = config::Config::default();
        config.doh.truncate(1);
        config.doh[0].url = format!("https://localhost:{}/dns-query", addr.port());
        config.doh[0].bootstrap = vec![addr.ip()];
        let pool = from_config(&config).unwrap();
        assert_eq!(pool.len(), 1);
        assert!(pool[0]
            .query(&client::build_query("example.test", 3), 0)
            .is_none());
        worker.join().unwrap();
    }

    #[test]
    fn circuit_breaker_opens_after_three_consecutive_failures_and_recovers_after_cooldown() {
        let breaker = CircuitBreaker::new(CIRCUIT_BREAKER_THRESHOLD, CIRCUIT_BREAKER_COOLDOWN);
        let t0 = Instant::now();
        let pool = from_config(&config::Config::default()).unwrap();
        assert_eq!(pool.len(), 2);
        let p0 = pool[0].name.as_str();
        let p1 = pool[1].name.as_str();

        // 1 and 2 failures keep the circuit closed.
        assert!(!breaker.record_failure_at(p0, t0));
        assert!(!breaker.is_open_at(p0, t0));
        assert!(!breaker.record_failure_at(p0, t0 + Duration::from_secs(1)));
        assert!(!breaker.is_open_at(p0, t0 + Duration::from_secs(1)));

        // A success before the threshold resets the consecutive failure counter.
        breaker.record_success(p0);
        assert!(!breaker.record_failure_at(p0, t0 + Duration::from_secs(2)));
        assert!(!breaker.record_failure_at(p0, t0 + Duration::from_secs(3)));
        assert!(!breaker.is_open_at(p0, t0 + Duration::from_secs(3)));

        // 3rd consecutive failure opens the circuit for 120s.
        let trip_at = t0 + Duration::from_secs(4);
        assert!(breaker.record_failure_at(p0, trip_at));
        assert!(breaker.is_open_at(p0, trip_at));
        assert!(breaker.is_open_at(p0, trip_at + Duration::from_secs(119)));
        assert_eq!(
            breaker.active_indices_at(&pool, trip_at + Duration::from_secs(60)),
            vec![1]
        );

        // If ALL providers trip, fallback keeps every provider eligible for recovery.
        for s in 0..3 {
            breaker.record_failure_at(p1, trip_at + Duration::from_secs(s));
        }
        assert!(breaker.is_open_at(p1, trip_at + Duration::from_secs(10)));
        assert_eq!(
            breaker.active_indices_at(&pool, trip_at + Duration::from_secs(10)),
            vec![0, 1]
        );

        // After 120s cooldown expires, half-open allows a probe; failing re-opens immediately.
        let half_open = trip_at + CIRCUIT_BREAKER_COOLDOWN;
        assert!(!breaker.is_open_at(p0, half_open));
        assert!(breaker.record_failure_at(p0, half_open));
        assert!(breaker.is_open_at(p0, half_open + Duration::from_secs(1)));

        // A half-open success fully closes the circuit again.
        let second_half_open = half_open + CIRCUIT_BREAKER_COOLDOWN;
        assert!(!breaker.is_open_at(p0, second_half_open));
        breaker.record_success(p0);
        assert!(!breaker.record_failure_at(p0, second_half_open + Duration::from_secs(1)));

        // Network change reset clears every open breaker immediately.
        breaker.reset();
        assert!(!breaker.is_open_at(p1, trip_at + Duration::from_secs(10)));
    }
}
