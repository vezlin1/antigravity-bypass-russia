use crate::net::client::{nodata_response, question_name, question_type};
use crate::net::resolvers;
use crate::net::routes::RoutePolicy;
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::PathBuf;
// quiet_after and its test use it on every platform.
#[cfg(any(windows, target_os = "linux", test))]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
pub const LISTEN_IP: &str = "127.0.0.1";
#[cfg(target_os = "linux")]
pub const LISTEN_IP: &str = "127.0.0.55";
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub const LISTEN_IP: &str = "127.0.0.53";

/// Full loopback pool used to avoid single-IP port 53 conflicts (#92, #98).
pub const LOOPBACK_POOL_RANGE: &[&str] = &[
    "127.0.0.53",
    "127.0.0.54",
    "127.0.0.55",
    "127.0.0.56",
    "127.0.0.57",
    "127.0.0.58",
    "127.0.0.59",
];

#[cfg(target_os = "macos")]
pub const LISTEN_POOL: &[&str] = &["127.0.0.1"];
#[cfg(target_os = "linux")]
pub const LISTEN_POOL: &[&str] = &[
    "127.0.0.55",
    "127.0.0.56",
    "127.0.0.57",
    "127.0.0.58",
    "127.0.0.59",
    "127.0.0.54",
    "127.0.0.53",
];
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub const LISTEN_POOL: &[&str] = LOOPBACK_POOL_RANGE;

pub const LISTEN_PORT: u16 = 53;
pub const HEALTH_PORT: u16 = 15353;
pub const HEALTH_NAME: &str = "antigravity-relay-health.invalid";
// A miss can block a worker for the whole upstream budget; keep queries from queuing behind it.
const WORKER_THREADS: usize = 32;
// Workers are added only while every running one is busy and leave after a
// quiet minute, so an idle relay keeps a couple of small threads.
const MIN_WORKERS: usize = 2;
const WORKER_IDLE_EXIT: Duration = Duration::from_secs(60);
// Upstream lookups and DoH transfers run on their own threads; a worker only
// parses packets and coordinates them.
const WORKER_STACK: usize = 512 * 1024;

type Job = (Vec<u8>, std::net::SocketAddr);
type Handler = Box<dyn Fn(Job) + Send + Sync>;
// Same bound as the former channel: a flood beyond it is dropped, not queued.
const QUEUE_LIMIT: usize = 256;

struct PoolState {
    jobs: std::collections::VecDeque<Job>,
    /// Workers waiting for a job, including ones that are still starting.
    idle: usize,
    total: usize,
}

/// Grows from MIN_WORKERS to WORKER_THREADS while queued jobs outnumber idle
/// workers. Every worker has its own idle timer, so extra workers leave
/// independently after a quiet `idle_exit`.
struct WorkerPool {
    state: Mutex<PoolState>,
    ready: std::sync::Condvar,
    handler: Handler,
    idle_exit: Duration,
}

impl WorkerPool {
    fn new(handler: Handler, idle_exit: Duration) -> Arc<Self> {
        let pool = Arc::new(Self {
            state: Mutex::new(PoolState {
                jobs: std::collections::VecDeque::new(),
                idle: 0,
                total: 0,
            }),
            ready: std::sync::Condvar::new(),
            handler,
            idle_exit,
        });
        for _ in 0..MIN_WORKERS {
            let reserved = {
                let mut state = pool.lock();
                Self::reserve(&mut state)
            };
            if reserved {
                Self::spawn(&pool);
            }
        }
        pool
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Counts a new worker as idle before it starts, so a burst of submits
    /// does not spawn a thread per job while earlier ones are still starting.
    fn reserve(state: &mut PoolState) -> bool {
        if state.total >= WORKER_THREADS {
            return false;
        }
        state.total += 1;
        state.idle += 1;
        true
    }

    fn spawn(pool: &Arc<Self>) {
        let worker = Arc::clone(pool);
        let spawned = thread::Builder::new()
            .name("ag-dns-worker".into())
            .stack_size(WORKER_STACK)
            .spawn(move || worker.run());
        if spawned.is_err() {
            let mut state = pool.lock();
            state.total -= 1;
            state.idle -= 1;
        }
    }

    /// Queues a job; false when the queue is full and the packet is dropped.
    fn submit(pool: &Arc<Self>, job: Job) -> bool {
        let grow = {
            let mut state = pool.lock();
            if state.jobs.len() >= QUEUE_LIMIT {
                return false;
            }
            state.jobs.push_back(job);
            state.jobs.len() > state.idle && Self::reserve(&mut state)
        };
        pool.ready.notify_one();
        if grow {
            Self::spawn(pool);
        }
        true
    }

    fn run(&self) {
        let mut state = self.lock();
        let mut idle_since = Instant::now();
        loop {
            if let Some(job) = state.jobs.pop_front() {
                state.idle -= 1;
                drop(state);
                (self.handler)(job);
                state = self.lock();
                state.idle += 1;
                idle_since = Instant::now();
                continue;
            }
            let waited = idle_since.elapsed();
            if waited >= self.idle_exit {
                if state.total > MIN_WORKERS {
                    state.total -= 1;
                    state.idle -= 1;
                    return;
                }
                idle_since = Instant::now();
                continue;
            }
            state = self
                .ready
                .wait_timeout(state, self.idle_exit - waited)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    #[cfg(test)]
    fn workers(&self) -> usize {
        self.lock().total
    }
}

static UPSTREAM_CACHE: std::sync::RwLock<Option<Vec<Ipv4Addr>>> = std::sync::RwLock::new(None);
static IF_INDEX_CACHE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static LISTEN_IP_CACHE: std::sync::RwLock<Option<Ipv4Addr>> = std::sync::RwLock::new(None);

#[cfg(any(windows, test))]
#[derive(Default)]
struct NetworkRefresh {
    applied: Option<(u32, Ipv4Addr)>,
}

#[cfg(any(windows, test))]
impl NetworkRefresh {
    fn update(
        &mut self,
        physical: Option<(u32, Ipv4Addr)>,
        mut apply: impl FnMut(u32, Ipv4Addr) -> Result<(), String>,
    ) -> Result<(), String> {
        let Some((interface, gateway)) = physical else {
            // Retry even the same gateway when connectivity returns after sleep.
            self.applied = None;
            return Ok(());
        };
        if self.applied != physical {
            apply(interface, gateway)?;
            // An interrupted/locked refresh is retried, never marked complete.
            self.applied = physical;
        }
        Ok(())
    }
}

#[cfg(windows)]
fn refresh_windows_network(state: &mut NetworkRefresh) -> Result<(), String> {
    let physical = super::egress::detect_physical().and_then(|(interface, gateway)| {
        gateway
            .parse::<Ipv4Addr>()
            .ok()
            .map(|gateway| (interface, gateway))
    });
    state.update(physical, |interface, gateway| {
        // Setup/rollback owns this same lock. A foreground setup has already
        // prepared the routes before launching us; retry after it releases it.
        let _configuration = super::configuration_lock()?;
        super::routes::restore_recorded_routes(interface, gateway)?;
        save_if_index(interface)?;
        clear_upstream_cache();
        resolvers::invalidate_network_caches();
        Ok(())
    })
}

#[cfg(windows)]
struct RouteNotifications {
    handle: *mut std::ffi::c_void,
    context: Option<Box<mpsc::SyncSender<()>>>,
}

#[cfg(windows)]
#[link(name = "iphlpapi")]
extern "system" {
    fn NotifyRouteChange2(
        family: u16,
        callback: unsafe extern "system" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, u32),
        context: *mut std::ffi::c_void,
        initial: u8,
        handle: *mut *mut std::ffi::c_void,
    ) -> u32;
    fn CancelMibChangeNotify2(handle: *mut std::ffi::c_void) -> u32;
}

#[cfg(windows)]
unsafe extern "system" fn route_changed(
    context: *mut std::ffi::c_void,
    _row: *mut std::ffi::c_void,
    _notification: u32,
) {
    // Coalesce notifications, including the routes we recreate ourselves.
    // No network query, blocking send or lock runs on the OS callback thread.
    let sender = &*context.cast::<mpsc::SyncSender<()>>();
    let _ = sender.try_send(());
}

#[cfg(windows)]
impl RouteNotifications {
    fn new(sender: mpsc::SyncSender<()>, family: u16) -> Option<Self> {
        let mut context = Box::new(sender);
        let mut handle = std::ptr::null_mut();
        let code = unsafe {
            NotifyRouteChange2(
                family,
                route_changed,
                (&mut *context as *mut mpsc::SyncSender<()>).cast(),
                0,
                &mut handle,
            )
        };
        if code != 0 {
            return None;
        }
        Some(Self {
            handle,
            context: Some(context),
        })
    }
}

#[cfg(windows)]
impl Drop for RouteNotifications {
    fn drop(&mut self) {
        // Cancellation runs outside the callback and waits for pending calls.
        if unsafe { CancelMibChangeNotify2(self.handle) } != 0 {
            // On an unexpected cancellation failure preserve the callback's
            // allocation until process exit instead of exposing freed memory.
            if let Some(context) = self.context.take() {
                let _ = Box::leak(context);
            }
        }
    }
}

/// Interval between periodic runtime TLS/HTTP health checks of active pinned relays (3–5 min).
const PIN_HEALTH_INTERVAL: Duration = Duration::from_secs(240);
/// Maximum size of `dns_relay.log` before rotating to `dns_relay.log.old`.
const FATAL_LOG_MAX_BYTES: u64 = 256 * 1024;

/// Single host rotation produced by `rotate_active_relay()`.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayRotation {
    pub host: String,
    pub previous: Ipv4Addr,
    pub current: Ipv4Addr,
}

/// Summary returned by `rotate_active_relay()`.
#[allow(dead_code)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayRotationReport {
    pub rotated: Vec<RelayRotation>,
    pub unchanged: Vec<(String, Ipv4Addr)>,
}

/// Manually rotates active pinned relays to the next healthy candidate in
/// `proxy_rank.conf` (or fresh DNS fallback), updating `hosts` / `proxy_rank.conf`
/// and flushing caches.
#[allow(dead_code)]
pub fn rotate_active_relay() -> Result<RelayRotationReport, String> {
    super::rank::rotate_active_pins()
}

#[cfg(windows)]
fn start_network_refresh(policy: RoutePolicy) {
    // Route discovery and recovery can invoke OS utilities. Keep every one of
    // those operations off the DNS startup/readiness path, including boot.
    thread::spawn(move || {
        let (wake, notifications) = mpsc::sync_channel(1);
        let family = if policy == RoutePolicy::System { 0 } else { 2 }; // AF_UNSPEC / AF_INET
        let subscription = RouteNotifications::new(wake.clone(), family);
        let _keep_channel_open = wake;
        if policy == RoutePolicy::System {
            return refresh_system_network(&notifications, subscription.is_some());
        }
        let mut state = NetworkRefresh::default();
        let mut previous_error = None;
        let mut last_pin_check = Instant::now();
        let mut pin_error: Option<String> = None;
        loop {
            let error = refresh_windows_network(&mut state).err();
            if error != previous_error {
                match &error {
                    Some(error) => log_event(&format!("Обновление подключения отложено: {error}")),
                    None => log_event("Маршруты и DNS обновлены для текущего подключения"),
                }
            }
            if error.is_none() && last_pin_check.elapsed() >= PIN_HEALTH_INTERVAL {
                match super::rank::refresh_active_pins(|| notifications.try_recv().is_err()) {
                    Ok(_) => {
                        pin_error = None;
                        last_pin_check = Instant::now();
                    }
                    Err(err) => {
                        if pin_error.as_deref() != Some(err.as_str()) {
                            log_event(&format!("Проверка резервных адресов отложена: {err}"));
                            pin_error = Some(err);
                        }
                    }
                }
            }
            let delay = if error.is_some() || state.applied.is_none() {
                Duration::from_secs(5)
            } else {
                Duration::from_secs(60)
            };
            previous_error = error;
            // Notifications react immediately to adapter/gateway changes. The
            // timeout covers offline boot, a busy foreground lock and missed
            // notifications without repeatedly spawning utilities on VPNs.
            let changed = notifications.recv_timeout(delay).is_ok();
            if changed {
                super::rank::clear_pin_quarantine();
            }
        }
    });
}

#[cfg(not(windows))]
fn start_network_refresh(policy: RoutePolicy) {
    let _ = policy;
    // Cross-platform periodic pin health monitor for macOS and Linux (#95, #96, #105):
    // every 4 minutes checks active pinned relays and rotates failed/5xx pins to the
    // next healthy candidate in `proxy_rank.conf`.
    let _ = thread::Builder::new()
        .name("ag-pin-health".into())
        .spawn(|| {
            let mut retry = false;
            let mut consecutive_errors: u32 = 0;
            let mut last_error: Option<String> = None;
            loop {
                let delay = if retry {
                    pin_retry_delay(consecutive_errors)
                } else {
                    PIN_HEALTH_INTERVAL
                };
                thread::sleep(delay);
                retry = match super::rank::refresh_active_pins(|| true) {
                    Ok(all_healthy) => {
                        last_error = None;
                        consecutive_errors = 0;
                        !all_healthy
                    }
                    Err(error) => {
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        if last_error.as_deref() != Some(error.as_str()) {
                            log_event(&format!("Проверка резервных адресов отложена: {error}"));
                            last_error = Some(error);
                        }
                        true
                    }
                };
            }
        });
}

/// Waits until no route change arrives for `QUIET`, at most `LIMIT` in all;
/// false when the notification channel is gone.
#[cfg(windows)]
fn wait_for_quiet(notifications: &mpsc::Receiver<()>) -> bool {
    const QUIET: Duration = Duration::from_millis(1500);
    const LIMIT: Duration = Duration::from_secs(5);
    quiet_after(LIMIT, || notifications.recv_timeout(QUIET))
}

#[cfg(any(windows, test))]
fn quiet_after(
    limit: Duration,
    mut next: impl FnMut() -> Result<(), mpsc::RecvTimeoutError>,
) -> bool {
    let deadline = std::time::Instant::now() + limit;
    loop {
        match next() {
            Ok(()) if std::time::Instant::now() < deadline => continue,
            Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => return true,
            Err(mpsc::RecvTimeoutError::Disconnected) => return false,
        }
    }
}

fn pin_retry_delay(consecutive_errors: u32) -> Duration {
    match consecutive_errors {
        0 => Duration::from_secs(10),
        1 => Duration::from_secs(30),
        2 => Duration::from_secs(60),
        3 => Duration::from_secs(120),
        _ => Duration::from_secs(300),
    }
}

#[cfg(any(windows, test))]
fn next_system_refresh_delay(
    retry: bool,
    subscribed: bool,
    consecutive_pin_errors: u32,
    since_last_health: Duration,
    poll: Duration,
    health_interval: Duration,
) -> Duration {
    if retry {
        return pin_retry_delay(consecutive_pin_errors);
    }
    let until_health = health_interval.saturating_sub(since_last_health);
    if subscribed {
        // Wake periodically for active pin health checks even without OS route changes (#95, #96, #105).
        until_health.max(Duration::from_secs(1))
    } else {
        poll.min(until_health.max(Duration::from_secs(1)))
    }
}

#[cfg(windows)]
fn refresh_system_network(notifications: &mpsc::Receiver<()>, subscribed: bool) {
    const POLL: Duration = Duration::from_secs(30);
    let mut retry = true;
    let mut pin_error: Option<String> = None;
    let mut consecutive_pin_errors: u32 = 0;
    let mut follow_error = None;
    let mut last_health_check = Instant::now();
    loop {
        let delay = next_system_refresh_delay(
            retry,
            subscribed,
            consecutive_pin_errors,
            last_health_check.elapsed(),
            POLL,
            PIN_HEALTH_INTERVAL,
        );
        let changed = match notifications.recv_timeout(delay) {
            Ok(()) => true,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => false,
        };
        // VPN clients commonly update several routes in succession. Wait for
        // the burst to end so the checks below run once, on the new network.
        if changed {
            if !wait_for_quiet(notifications) {
                return;
            }
            consecutive_pin_errors = 0;
            // Clear internal resolver caches and pin quarantine only on an actual
            // route change, never on repeated error retries when the network is unchanged.
            resolvers::invalidate_network_caches();
            super::rank::clear_pin_quarantine();
        }
        let periodic_due = !changed && !retry && last_health_check.elapsed() >= PIN_HEALTH_INTERVAL;
        if changed || retry || periodic_due {
            retry = match super::rank::refresh_active_pins(|| notifications.try_recv().is_err()) {
                Ok(ready) => {
                    pin_error = None;
                    consecutive_pin_errors = 0;
                    last_health_check = Instant::now();
                    !ready
                }
                Err(error) => {
                    consecutive_pin_errors = consecutive_pin_errors.saturating_add(1);
                    if pin_error.as_deref() != Some(error.as_str()) {
                        log_event(&format!("Обновление резервных адресов отложено: {error}"));
                        pin_error = Some(error);
                    }
                    true
                }
            };
        }
        // A VPN that blocks local DNS appeared or went away: move the web
        // versions of Gemini and AI Studio between the bypass and the VPN.
        if changed || retry || !subscribed {
            let error = match super::web_rules::follow_network() {
                Ok(super::web_rules::Follow::Settled) => None,
                Ok(super::web_rules::Follow::Retry) => {
                    retry = true;
                    None
                }
                Err(error) => {
                    retry = true;
                    Some(error)
                }
            };
            if error != follow_error {
                if let Some(error) = &error {
                    log_event(&format!(
                        "Переключение правил после смены VPN отложено: {error}"
                    ));
                }
                follow_error = error;
            }
        }
    }
}

static ANSWERED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// What the dashboard shows about the background service.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceStats {
    pub started_ms: u64,
    pub answered: u64,
}

fn stats_path() -> PathBuf {
    log_dir().join("stats.json")
}

/// Records the start, then the answer count every five minutes when it
/// changed: a status for the dashboard without a write per query.
fn start_stats_writer() {
    const PERIOD: Duration = Duration::from_secs(300);
    let started_ms = super::route_health::now_ms();
    let write = move |answered| {
        let stats = ServiceStats {
            started_ms,
            answered,
        };
        if let Ok(bytes) = serde_json::to_vec(&stats) {
            let _ = crate::system::fs_utils::robust_write_file(&stats_path(), &bytes);
        }
    };
    write(0);
    thread::spawn(move || {
        let mut written = 0;
        loop {
            thread::sleep(PERIOD);
            let answered = ANSWERED.load(std::sync::atomic::Ordering::Relaxed);
            if answered != written {
                write(answered);
                written = answered;
            }
        }
    });
}

pub fn read_stats() -> Option<ServiceStats> {
    serde_json::from_slice(&fs::read(stats_path()).ok()?).ok()
}

pub fn detach_console() {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn FreeConsole() -> i32;
        }
        unsafe {
            FreeConsole();
        }
    }
}

pub fn log_dir() -> PathBuf {
    crate::system::service::install_dir()
}

pub fn upstream_conf_path() -> PathBuf {
    log_dir().join("upstream.conf")
}

pub fn iface_conf_path() -> PathBuf {
    log_dir().join("iface.conf")
}

pub(super) fn mode_conf_path() -> PathBuf {
    log_dir().join("mode.conf")
}

pub fn listen_conf_path() -> PathBuf {
    log_dir().join("listen.conf")
}

pub fn service_source_record_path() -> PathBuf {
    log_dir().join("service-source.sha256")
}

/// Whether `ip` is a valid loopback address managed by our local DNS relay
/// (default `LISTEN_IP`, `127.0.0.1`, or any entry in `127.0.0.53..=127.0.0.59`).
pub fn is_relay_listen_ip(ip: &str) -> bool {
    let ip = ip.trim();
    ip == LISTEN_IP || ip == "127.0.0.1" || LOOPBACK_POOL_RANGE.contains(&ip)
}

pub fn listen_pool_ipv4() -> Vec<Ipv4Addr> {
    LISTEN_POOL
        .iter()
        .filter_map(|ip| ip.parse::<Ipv4Addr>().ok())
        .collect()
}

fn parse_allowed_listen_ip(raw: &str) -> Option<Ipv4Addr> {
    let trimmed = raw.trim();
    let parsed: Ipv4Addr = trimmed.parse().ok()?;
    let canonical = parsed.to_string();
    (canonical == LISTEN_IP || LISTEN_POOL.contains(&canonical.as_str())).then_some(parsed)
}

fn read_listen_ip_from(path: &std::path::Path) -> Option<Ipv4Addr> {
    let content = fs::read_to_string(path).ok()?;
    parse_allowed_listen_ip(&content)
}

/// Active loopback IPv4 address for the local DNS relay, persisted in `listen.conf`.
/// Defaults to `LISTEN_IP` when `listen.conf` is absent or invalid.
pub fn listen_ipv4() -> Ipv4Addr {
    if let Ok(lock) = LISTEN_IP_CACHE.read() {
        if let Some(ip) = *lock {
            return ip;
        }
    }
    let ip = read_listen_ip_from(&listen_conf_path())
        .unwrap_or_else(|| LISTEN_IP.parse::<Ipv4Addr>().unwrap());
    if let Ok(mut lock) = LISTEN_IP_CACHE.write() {
        *lock = Some(ip);
    }
    ip
}

/// Active loopback IP string for the local DNS relay (backwards-compatible helper).
pub fn listen_ip() -> String {
    listen_ipv4().to_string()
}

pub fn save_listen_ip(ip: Ipv4Addr) -> Result<(), String> {
    let canonical = ip.to_string();
    if parse_allowed_listen_ip(&canonical).is_none() {
        return Err(format!("Недопустимый loopback-адрес релея: {canonical}"));
    }
    crate::system::fs_utils::robust_write_file(
        &listen_conf_path(),
        format!("{canonical}\n").as_bytes(),
    )?;
    if let Ok(mut lock) = LISTEN_IP_CACHE.write() {
        *lock = Some(ip);
    }
    Ok(())
}

pub fn clear_listen_ip_config() -> Result<(), String> {
    match fs::remove_file(listen_conf_path()) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("Не удалось сбросить listen.conf: {error}")),
    }
    if let Ok(mut lock) = LISTEN_IP_CACHE.write() {
        *lock = None;
    }
    Ok(())
}

/// Checks whether both the primary DNS port and health port can be bound on `ip`.
pub fn can_bind_listen_ip(ip: Ipv4Addr) -> bool {
    let Ok(dns) = UdpSocket::bind((ip, LISTEN_PORT)) else {
        return false;
    };
    let Ok(health) = UdpSocket::bind((ip, HEALTH_PORT)) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    let tcp_ok = std::net::TcpListener::bind((ip, LISTEN_PORT)).is_ok();
    #[cfg(not(target_os = "linux"))]
    let tcp_ok = true;
    drop(health);
    drop(dns);
    tcp_ok
}

/// Picks the active relay IP from `candidates`: keeps `preferred_own` if our own
/// relay is already running there, otherwise returns the first candidate that can bind.
pub fn select_listen_ip_from(
    candidates: &[Ipv4Addr],
    preferred_own: Option<Ipv4Addr>,
    can_bind: impl Fn(Ipv4Addr) -> bool,
) -> Option<Ipv4Addr> {
    if let Some(ip) = preferred_own {
        if candidates.contains(&ip) {
            return Some(ip);
        }
    }
    candidates.iter().copied().find(|&ip| can_bind(ip))
}

pub fn save_upstream_config(servers: &[String]) -> Result<(), String> {
    crate::system::fs_utils::robust_write_file(
        &upstream_conf_path(),
        servers.join("\n").as_bytes(),
    )?;
    clear_upstream_cache();
    Ok(())
}

fn clear_upstream_cache() {
    if let Ok(mut lock) = UPSTREAM_CACHE.write() {
        *lock = None;
    }
}

pub(super) fn clear_settings_cache() {
    IF_INDEX_CACHE.store(0, std::sync::atomic::Ordering::SeqCst);
    clear_upstream_cache();
    if let Ok(mut lock) = LISTEN_IP_CACHE.write() {
        *lock = None;
    }
    invalidate_pin_cache();
    super::rank::clear_pin_quarantine();
    super::resolver_pool::forget_shared();
}

#[cfg(windows)]
const SYSTEM_ROUTE_MARKER: &[u8] = b"windows-system-route-v1\n";
#[cfg(target_os = "macos")]
const SYSTEM_ROUTE_MARKER: &[u8] = b"system-route-v1\n";

pub(super) fn load_route_policy() -> Result<RoutePolicy, String> {
    #[cfg(any(windows, target_os = "macos"))]
    match fs::read(mode_conf_path()) {
        Ok(marker) if marker == SYSTEM_ROUTE_MARKER => return Ok(RoutePolicy::System),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("Режим маршрутизации: {error}")),
    }
    Ok(RoutePolicy::Physical)
}

pub(super) fn save_route_policy(policy: RoutePolicy) -> Result<(), String> {
    #[cfg(any(windows, target_os = "macos"))]
    if policy == RoutePolicy::System {
        return crate::system::fs_utils::robust_write_file(&mode_conf_path(), SYSTEM_ROUTE_MARKER);
    }
    let _ = policy;
    match fs::remove_file(mode_conf_path()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Не удалось сбросить mode.conf: {error}")),
    }
}

pub fn save_if_index(idx: u32) -> Result<(), String> {
    crate::system::fs_utils::robust_write_file(&iface_conf_path(), idx.to_string().as_bytes())?;
    IF_INDEX_CACHE.store(idx, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

pub fn load_if_index() -> u32 {
    let cached = IF_INDEX_CACHE.load(std::sync::atomic::Ordering::SeqCst);
    if cached > 0 {
        return cached;
    }
    let p = iface_conf_path();
    if p.exists() {
        if let Ok(c) = fs::read_to_string(&p) {
            if let Ok(idx) = c.trim().parse::<u32>() {
                IF_INDEX_CACHE.store(idx, std::sync::atomic::Ordering::SeqCst);
                return idx;
            }
        }
    }
    0
}

pub fn load_upstream_servers() -> Vec<Ipv4Addr> {
    if let Ok(lock) = UPSTREAM_CACHE.read() {
        if let Some(cached) = lock.as_ref() {
            return cached.clone();
        }
    }

    let mut list = Vec::new();
    let p = upstream_conf_path();
    if p.exists() {
        if let Ok(c) = fs::read_to_string(&p) {
            for line in c.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
                    if !list.contains(&ip) {
                        list.push(ip);
                    }
                }
            }
        }
    }

    if list.is_empty() {
        for ip in crate::net::resolvers::all_provider_v4() {
            if let Ok(addr) = ip.parse::<Ipv4Addr>() {
                if !list.contains(&addr) {
                    list.push(addr);
                }
            }
        }
    }

    if let Ok(mut lock) = UPSTREAM_CACHE.write() {
        *lock = Some(list.clone());
    }
    list
}

pub fn log_path() -> PathBuf {
    log_dir().join("dns_relay.log")
}

pub(crate) fn log_line(msg: &str) {
    #[cfg(debug_assertions)]
    {
        let p = log_path();
        let _ = fs::create_dir_all(log_dir());
        if fs::metadata(&p)
            .map(|m| m.len() > 64 * 1024)
            .unwrap_or(false)
        {
            let _ = fs::remove_file(&p);
        }
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(p) {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = writeln!(f, "[{}] {}", ts, msg);
        }
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = msg;
    }
}

fn rotated_log_path(path: &std::path::Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".old");
    path.with_file_name(name)
}

fn log_fatal_to(path: &std::path::Path, msg: &str, max_bytes: u64) {
    if fs::metadata(path).is_ok_and(|m| m.len() >= max_bytes) {
        let old = rotated_log_path(path);
        let _ = fs::remove_file(&old);
        if fs::rename(path, &old).is_err() {
            // Fall back to truncating in place if rename is blocked (e.g. reader handle).
            let _ = fs::OpenOptions::new().write(true).truncate(true).open(path);
        }
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "[{}] FATAL: {}", ts, msg);
    }
}

pub fn log_fatal(msg: &str) {
    let p = log_path();
    let _ = fs::create_dir_all(log_dir());
    log_fatal_to(&p, msg, FATAL_LOG_MAX_BYTES);
}

pub fn run() -> Result<(), String> {
    // The watchdog trigger fired while setup is replacing this service.
    #[cfg(windows)]
    if crate::system::service::maintenance_active() {
        return Ok(());
    }
    #[cfg(windows)]
    crate::net::web_gateway::start();
    let policy = load_route_policy()?;
    start_network_refresh(policy);
    let listen_ip = listen_ipv4();
    let addr = format!("{}:{}", listen_ip, LISTEN_PORT);
    let socket =
        UdpSocket::bind(&addr).map_err(|e| format!("Не удалось занять {}: {}", addr, e))?;
    #[cfg(target_os = "linux")]
    start_tcp_listener(&addr)?;
    let _ = crate::net::socket::set_socket_buffers(&socket, 512 * 1024);
    log_line(&format!("start {}", addr));
    // Local readiness responds only when requested; it does not probe the Internet.
    let health = UdpSocket::bind((listen_ip, HEALTH_PORT)).map_err(|e| e.to_string())?;
    thread::spawn(move || {
        let mut bytes = [0u8; 512];
        while let Ok((n, peer)) = health.recv_from(&mut bytes) {
            if question_name(&bytes[..n])
                .is_some_and(|name| name.eq_ignore_ascii_case(HEALTH_NAME))
            {
                if let Some(reply) =
                    crate::net::client::address_response(&bytes[..n], &[Ipv4Addr::LOCALHOST])
                {
                    let _ = health.send_to(&reply, peer);
                }
            }
        }
    });
    let sock_arc = Arc::new(socket);

    let reply_socket = Arc::clone(&sock_arc);
    start_stats_writer();
    let pool = WorkerPool::new(
        Box::new(move |(query, client_addr): Job| {
            if let Some(resp) = relay(&query, policy) {
                if reply_socket.send_to(&resp, client_addr).is_ok() {
                    ANSWERED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            } else {
                let name = question_name(&query).unwrap_or_else(|| "?".into());
                log_fatal(&format!("no answer for {} from {:?}", name, client_addr));
            }
        }),
        WORKER_IDLE_EXIT,
    );

    let mut buf = [0u8; 1500];
    let mut backoff_ms = 100;
    loop {
        match sock_arc.recv_from(&mut buf) {
            Ok((n, client_addr)) => {
                backoff_ms = 100;
                if n >= 12 {
                    let query = buf[..n].to_vec();
                    WorkerPool::submit(&pool, (query, client_addr));
                }
            }
            Err(e) => {
                log_fatal(&format!("Socket recv error: {}", e));
                thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(2000);
            }
        }
    }
}

/// How often the relay re-reads `hosts` and the rank file for verified pins.
const PIN_REFRESH: Duration = Duration::from_secs(5);

type Pins = Arc<Vec<(String, Ipv4Addr)>>;

static PIN_CACHE: Mutex<Option<(Instant, Pins)>> = Mutex::new(None);

/// Clears the in-memory pin cache so freshly rotated pins are served immediately.
pub fn invalidate_pin_cache() {
    let mut cache = PIN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    *cache = None;
}

/// Verified addresses for Agent hosts: the current `hosts` pin (it may have
/// been replaced after a failed health check), else the rank leader.
/// A raw DoH answer is never verified: providers can return dead proxies
/// (e.g. 185.4.64.180 in #59, #62–#64), and when `hosts` is write-protected
/// (#56) the relay answer is the only one clients see.
fn verified_pins() -> Pins {
    let mut cache = PIN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((loaded, pins)) = cache.as_ref() {
        if loaded.elapsed() < PIN_REFRESH {
            return pins.clone();
        }
    }
    let pins = Arc::new(merge_pins(
        super::hosts::owned_entries().unwrap_or_default(),
        super::rank::leader_addresses(),
    ));
    *cache = Some((Instant::now(), pins.clone()));
    pins
}

fn merge_pins(
    owned: Vec<(String, Ipv4Addr)>,
    ranked: Vec<(String, Ipv4Addr)>,
) -> Vec<(String, Ipv4Addr)> {
    let mut pins: Vec<(String, Ipv4Addr)> = Vec::new();
    for (host, ip) in owned.into_iter().chain(ranked) {
        let host = super::route_health::host_name(&host);
        if super::provider::NRPT_AGENT.contains(&host.as_str())
            && !pins.iter().any(|(known, _)| *known == host)
        {
            pins.push((host, ip));
        }
    }
    pins
}

fn pinned_answer(query: &[u8], pins: &[(String, Ipv4Addr)]) -> Option<Vec<u8>> {
    if question_type(query) != Some(1) {
        return None;
    }
    let name = super::route_health::host_name(&question_name(query)?);
    let (_, ip) = pins.iter().find(|(host, _)| *host == name)?;
    crate::net::client::address_response(query, &[*ip])
}

fn answered_locally(qtype: Option<u16>) -> bool {
    // AAAA: pinned proxies are IPv4. SVCB/HTTPS (64/65): macOS asks for them on
    // every lookup, and waiting on upstream for them delays each connection.
    matches!(qtype, Some(28 | 64 | 65))
}

fn relay(query: &[u8], policy: RoutePolicy) -> Option<Vec<u8>> {
    // Answer HEALTH_NAME on the primary DNS port 53 as well as HEALTH_PORT so setup
    // and diagnostics can distinguish WFP/firewall blocking ag_dns:53 from DoH failures (#76).
    if question_name(query).is_some_and(|name| name.eq_ignore_ascii_case(HEALTH_NAME)) {
        return if question_type(query) == Some(1) {
            crate::net::client::address_response(query, &[Ipv4Addr::LOCALHOST])
        } else {
            Some(nodata_response(query))
        };
    }
    #[cfg(target_os = "linux")]
    if !super::linux_dns::is_target(&question_name(query)?) {
        return Some(
            super::linux_dns::passthrough(query)
                .unwrap_or_else(|| crate::net::client::servfail_response(query)),
        );
    }
    if answered_locally(question_type(query)) {
        return Some(nodata_response(query));
    }
    if let Some(reply) = pinned_answer(query, &verified_pins()) {
        log_line(&format!(
            "{:<12} {}",
            "pinned",
            question_name(query).unwrap_or_default()
        ));
        return Some(reply);
    }

    let if_index = match policy {
        RoutePolicy::Physical => load_if_index(),
        #[cfg(any(windows, target_os = "macos"))]
        RoutePolicy::System => 0,
    };
    match resolvers::resolve_best(query, if_index) {
        Some(hit) => {
            log_line(&format!(
                "{:<12} {} [{}]",
                resolvers::verdict_tag(hit.verdict),
                question_name(query).unwrap_or_default(),
                hit.provider
            ));
            Some(hit.reply)
        }
        None => Some(crate::net::client::servfail_response(query)),
    }
}

#[cfg(target_os = "linux")]
fn start_tcp_listener(addr: &str) -> Result<(), String> {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(addr).map_err(|e| format!("TCP DNS {addr}: {e}"))?;
    let (tx, rx) = mpsc::sync_channel::<std::net::TcpStream>(32);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..8 {
        let rx = Arc::clone(&rx);
        thread::spawn(move || loop {
            let Ok(mut stream) = rx.lock().unwrap().recv() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let mut length = [0; 2];
            if stream.read_exact(&mut length).is_err() {
                continue;
            }
            let mut query = vec![0; u16::from_be_bytes(length) as usize];
            if query.len() < 12 || stream.read_exact(&mut query).is_err() {
                continue;
            }
            if let Some(reply) = relay(&query, RoutePolicy::Physical) {
                if let Ok(length) = u16::try_from(reply.len()) {
                    let _ = stream
                        .write_all(&length.to_be_bytes())
                        .and_then(|_| stream.write_all(&reply));
                }
            }
        });
    }
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = tx.try_send(stream);
        }
    });
    Ok(())
}

pub fn log_event(msg: &str) {
    let _ = super::config::ensure_directory();
    let dir = super::config::directory();
    let path = dir.join("network-events.log");
    if fs::metadata(&path).is_ok_and(|m| m.len() > 256 * 1024) {
        let _ = fs::rename(&path, dir.join("network-events.previous.log"));
    }
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = super::config::inherit_directory_owner(&path);
        let _ = writeln!(
            file,
            "[{}] {}",
            super::route_health::now_ms(),
            msg.replace(['\r', '\n'], " ")
        );
    }
}

#[cfg(windows)]
pub fn local_dns_available() -> Result<bool, String> {
    match probe_local_dns() {
        Ok(passed) => Ok(passed),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(format!("Проверка локального DNS: {error}")),
    }
}

#[cfg(windows)]
fn probe_local_dns() -> std::io::Result<bool> {
    let receiver = UdpSocket::bind("127.0.0.254:53")?;
    receiver.set_read_timeout(Some(Duration::from_millis(250)))?;
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    let packet = crate::net::client::build_query(HEALTH_NAME, 0xA657);
    sender.send_to(&packet, receiver.local_addr()?)?;
    let mut bytes = [0u8; 512];
    let (n, peer) = receiver.recv_from(&mut bytes)?;
    Ok(peer == sender.local_addr()? && bytes[..n] == packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_hosts_get_verified_pins_and_other_queries_fall_through() {
        use crate::net::client::{address_response, answer_addrs, build_query};
        let hosts_pin = Ipv4Addr::new(45, 131, 64, 204);
        let replaced_leader = Ipv4Addr::new(5, 175, 161, 40);
        let daily_leader = Ipv4Addr::new(31, 31, 207, 68);
        let pins = merge_pins(
            vec![
                ("CLOUDCODE-PA.GOOGLEAPIS.COM".into(), hosts_pin),
                ("unrelated.test".into(), Ipv4Addr::new(192, 0, 2, 1)),
            ],
            vec![
                ("cloudcode-pa.googleapis.com".into(), replaced_leader),
                ("daily-cloudcode-pa.googleapis.com".into(), daily_leader),
            ],
        );
        // The hosts pin wins over a stale rank leader; non-Agent hosts are ignored.
        assert_eq!(
            pins,
            vec![
                ("cloudcode-pa.googleapis.com".to_string(), hosts_pin),
                (
                    "daily-cloudcode-pa.googleapis.com".to_string(),
                    daily_leader
                ),
            ]
        );

        let query = build_query("cloudcode-pa.googleapis.com.", 0x1234);
        let reply = pinned_answer(&query, &pins).unwrap();
        assert_eq!(answer_addrs(&reply), vec![std::net::IpAddr::V4(hosts_pin)]);
        assert_eq!(reply[..2], [0x12, 0x34]);
        assert_eq!(reply, address_response(&query, &[hosts_pin]).unwrap());

        // Unranked Agent host (skipped primary), other names and AAAA use the normal path.
        assert!(pinned_answer(&build_query("aicode.googleapis.com", 1), &pins).is_none());
        assert!(pinned_answer(&build_query("unrelated.test", 1), &pins).is_none());
        let mut aaaa = build_query("cloudcode-pa.googleapis.com", 1);
        let qtype = aaaa.len() - 4;
        aaaa[qtype..qtype + 2].copy_from_slice(&28u16.to_be_bytes());
        assert!(pinned_answer(&aaaa, &pins).is_none());
    }

    #[test]
    fn route_bursts_are_waited_out_but_not_forever() {
        // Three events, then silence: one refresh after the burst.
        let mut events = vec![Ok(()), Ok(()), Ok(()), Err(mpsc::RecvTimeoutError::Timeout)];
        events.reverse();
        assert!(quiet_after(Duration::from_secs(5), || events
            .pop()
            .unwrap()));
        assert!(events.is_empty());
        // A VPN that never stops changing routes: give up waiting at the limit.
        let mut calls = 0;
        assert!(quiet_after(Duration::ZERO, || {
            calls += 1;
            Ok(())
        }));
        assert_eq!(calls, 1);
        // The service is shutting down.
        assert!(!quiet_after(Duration::from_secs(5), || Err(
            mpsc::RecvTimeoutError::Disconnected
        )));
    }

    #[cfg(windows)]
    #[test]
    fn route_notifications_are_coalesced_without_blocking_the_os_callback() {
        let (mut sender, receiver) = mpsc::sync_channel(1);
        for _ in 0..3 {
            unsafe {
                route_changed(
                    (&mut sender as *mut mpsc::SyncSender<()>).cast(),
                    std::ptr::null_mut(),
                    0,
                );
            }
        }
        receiver.try_recv().unwrap();
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }

    #[test]
    fn startup_and_gateway_changes_restore_routes_once_per_connection() {
        let mut refresh = NetworkRefresh::default();
        let ethernet = Some((7, "192.0.2.1".parse().unwrap()));
        let wifi = Some((9, "198.51.100.1".parse().unwrap()));
        let changed_gateway = Some((9, "198.51.100.254".parse().unwrap()));
        let mut applied = Vec::new();
        for connection in [
            None,
            ethernet,
            ethernet,
            wifi,
            changed_gateway,
            None,
            changed_gateway,
        ] {
            refresh
                .update(connection, |interface, gateway| {
                    applied.push((interface, gateway));
                    Ok(())
                })
                .unwrap();
        }
        assert_eq!(
            applied,
            [
                ethernet.unwrap(),
                wifi.unwrap(),
                changed_gateway.unwrap(),
                changed_gateway.unwrap()
            ]
        );
    }

    #[test]
    fn failed_or_busy_startup_refresh_is_retried_without_losing_the_last_connection() {
        let mut refresh = NetworkRefresh::default();
        let original = Some((7, "192.0.2.1".parse().unwrap()));
        let changed = Some((9, "198.51.100.1".parse().unwrap()));
        assert!(refresh
            .update(original, |_, _| Err("foreground owns lock".into()))
            .is_err());
        assert_eq!(refresh.applied, None);
        refresh.update(original, |_, _| Ok(())).unwrap();
        assert!(refresh
            .update(changed, |_, _| Err("route operation failed".into()))
            .is_err());
        assert_eq!(refresh.applied, original);
        let mut retried = false;
        refresh
            .update(changed, |_, _| {
                retried = true;
                Ok(())
            })
            .unwrap();
        assert!(retried);
        assert_eq!(refresh.applied, changed);
    }

    #[test]
    fn worker_pool_answers_relay_jobs_and_stays_bounded() {
        let relay_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let reply_socket = Arc::clone(&relay_socket);
        let pool = WorkerPool::new(
            Box::new(move |(query, client_addr): Job| {
                if let Some(resp) = relay(&query, RoutePolicy::Physical) {
                    let _ = reply_socket.send_to(&resp, client_addr);
                }
            }),
            WORKER_IDLE_EXIT,
        );
        assert_eq!(pool.workers(), MIN_WORKERS);
        // AAAA questions are answered locally, without upstream traffic.
        let jobs = 40u16;
        for id in 0..jobs {
            let mut query =
                crate::net::client::build_query("daily-cloudcode-pa.googleapis.com", id);
            let at = query.len() - 4;
            query[at..at + 2].copy_from_slice(&28u16.to_be_bytes());
            assert!(WorkerPool::submit(
                &pool,
                (query, client.local_addr().unwrap())
            ));
        }
        let mut answered = std::collections::HashSet::new();
        let mut bytes = [0u8; 512];
        while answered.len() < usize::from(jobs) {
            let (n, _) = client.recv_from(&mut bytes).unwrap();
            answered.insert(u16::from_be_bytes([bytes[0], bytes[1]]));
            assert!(n >= 12);
        }
        assert!((MIN_WORKERS..=WORKER_THREADS).contains(&pool.workers()));
    }

    #[test]
    fn worker_pool_grows_for_a_burst_and_extra_workers_retire_independently() {
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let finished = Arc::clone(&done);
        let pool = WorkerPool::new(
            Box::new(move |_: Job| {
                std::thread::sleep(Duration::from_millis(20));
                finished.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
            Duration::from_millis(200),
        );
        let client: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
        let burst = || {
            let started = Instant::now();
            let before = done.load(std::sync::atomic::Ordering::SeqCst);
            for _ in 0..32 {
                assert!(WorkerPool::submit(&pool, (vec![0; 12], client)));
            }
            while done.load(std::sync::atomic::Ordering::SeqCst) < before + 32 {
                std::thread::sleep(Duration::from_millis(1));
            }
            started.elapsed()
        };
        // 32 jobs of 20 ms take 320 ms on two workers; the pool must grow.
        let first = burst();
        assert!(first < Duration::from_millis(200), "{first:?}");
        assert!(pool.workers() > MIN_WORKERS);
        // Each extra worker has its own idle timer: all of them leave after
        // one quiet period, not one per period.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(pool.workers(), MIN_WORKERS);
        let second = burst();
        assert!(second < Duration::from_millis(200), "{second:?}");
    }

    #[test]
    fn address_family_and_service_binding_questions_skip_upstream() {
        for qtype in [28u16, 64, 65] {
            let mut query = crate::net::client::build_query("daily-cloudcode-pa.googleapis.com", 7);
            let at = query.len() - 4;
            query[at..at + 2].copy_from_slice(&qtype.to_be_bytes());
            assert_eq!(question_type(&query), Some(qtype));
            let reply = relay(&query, RoutePolicy::Physical).unwrap();
            assert!(crate::net::client::is_successful_response(&reply));
            assert!(crate::net::client::answer_addrs(&reply).is_empty());
        }
        assert!(!answered_locally(Some(1)));
        assert!(!answered_locally(None));
    }

    #[test]
    fn health_name_is_answered_locally_on_primary_dns_port() {
        let query = crate::net::client::build_query(HEALTH_NAME, 0x7653);
        let reply = relay(&query, RoutePolicy::Physical).unwrap();
        assert!(crate::net::client::response_matches(&query, &reply));
        assert!(crate::net::client::is_successful_response(&reply));
        assert_eq!(
            crate::net::client::answer_addrs(&reply),
            vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );

        let mixed = crate::net::client::build_query("Antigravity-Relay-Health.INVALID", 0x7654);
        let reply = relay(&mixed, RoutePolicy::Physical).unwrap();
        assert_eq!(
            crate::net::client::answer_addrs(&reply),
            vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );

        let mut aaaa = crate::net::client::build_query(HEALTH_NAME, 0x7655);
        let at = aaaa.len() - 4;
        aaaa[at..at + 2].copy_from_slice(&28u16.to_be_bytes());
        let reply = relay(&aaaa, RoutePolicy::Physical).unwrap();
        assert!(crate::net::client::is_successful_response(&reply));
        assert!(crate::net::client::answer_addrs(&reply).is_empty());
    }

    #[test]
    fn dynamic_loopback_pool_validates_config_and_selects_next_free_ip() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("listen.conf");
        assert_eq!(read_listen_ip_from(&conf), None);

        #[cfg(not(target_os = "macos"))]
        {
            fs::write(&conf, "127.0.0.54\n").unwrap();
            assert_eq!(
                read_listen_ip_from(&conf),
                Some(Ipv4Addr::new(127, 0, 0, 54))
            );
            fs::write(&conf, "127.0.0.59\n").unwrap();
            assert_eq!(
                read_listen_ip_from(&conf),
                Some(Ipv4Addr::new(127, 0, 0, 59))
            );
        }
        // Disallowed/external IPs must never be accepted from listen.conf.
        for bad in ["8.8.8.8", "127.0.0.60", "127.65.71.1", "0.0.0.0", "not-an-ip"] {
            fs::write(&conf, bad).unwrap();
            assert_eq!(read_listen_ip_from(&conf), None, "unexpectedly accepted {bad}");
        }

        let pool = [
            Ipv4Addr::new(127, 0, 0, 53),
            Ipv4Addr::new(127, 0, 0, 54),
            Ipv4Addr::new(127, 0, 0, 55),
        ];
        // When default 127.0.0.53 is occupied by a foreign specific-IP binder, pick 127.0.0.54.
        assert_eq!(
            select_listen_ip_from(&pool, None, |ip| ip != Ipv4Addr::new(127, 0, 0, 53)),
            Some(Ipv4Addr::new(127, 0, 0, 54))
        );
        // When our own service is already running on 127.0.0.53, keep it without hopping.
        assert_eq!(
            select_listen_ip_from(&pool, Some(Ipv4Addr::new(127, 0, 0, 53)), |_| false),
            Some(Ipv4Addr::new(127, 0, 0, 53))
        );
        // When all pool IPs are blocked (e.g. wildcard 0.0.0.0:53), return None.
        assert_eq!(select_listen_ip_from(&pool, None, |_| false), None);

        assert!(is_relay_listen_ip("127.0.0.53"));
        assert!(is_relay_listen_ip("127.0.0.59"));
        assert!(is_relay_listen_ip("127.0.0.1"));
        assert!(!is_relay_listen_ip("127.65.71.1"));
        assert!(!is_relay_listen_ip("37.230.192.51"));
    }

    #[test]
    fn system_refresh_wakes_periodically_even_when_route_notifications_are_subscribed() {
        let poll = Duration::from_secs(30);
        let health = PIN_HEALTH_INTERVAL;
        // Right after a healthy check, subscribed waits for the full health interval (not forever).
        let wait = next_system_refresh_delay(false, true, 0, Duration::ZERO, poll, health);
        assert_eq!(wait, health);
        // Halfway through the health interval, waits only the remaining time.
        let half =
            next_system_refresh_delay(false, true, 0, Duration::from_secs(100), poll, health);
        assert_eq!(half, Duration::from_secs(140));
        // When health check is already due, wakes promptly (1s floor, never spins at 0).
        let due = next_system_refresh_delay(false, true, 0, health, poll, health);
        assert_eq!(due, Duration::from_secs(1));
        // On retry, uses exponential backoff regardless of subscription.
        assert_eq!(
            next_system_refresh_delay(true, true, 2, Duration::ZERO, poll, health),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn log_fatal_rotates_to_old_at_size_limit_and_stays_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("dns_relay.log");
        let old = dir.path().join("dns_relay.log.old");
        let limit = 128u64;

        // Write 4 entries (~49 bytes each): entries 0..3 exceed 128 bytes so entry 3 triggers rotation.
        for i in 0..4 {
            log_fatal_to(&log, &format!("first-batch-entry-{i:02}-payload"), limit);
        }
        assert!(old.is_file(), "expected rotated dns_relay.log.old to exist");
        assert!(fs::metadata(&log).unwrap().len() < limit);
        let first_old = fs::read_to_string(&old).unwrap();
        assert!(first_old.contains("first-batch-entry-00"), "{first_old}");
        let active_log = fs::read_to_string(&log).unwrap();
        assert!(active_log.contains("first-batch-entry-03"), "{active_log}");

        // Second rotation cleanly replaces dns_relay.log.old (important on Windows).
        for i in 0..4 {
            log_fatal_to(&log, &format!("second-batch-entry-{i:02}-payload"), limit);
        }
        assert!(old.is_file());
        assert!(fs::metadata(&log).unwrap().len() < limit);
        let second_old = fs::read_to_string(&old).unwrap();
        assert!(second_old.contains("second-batch-entry-"), "{second_old}");
    }
}
