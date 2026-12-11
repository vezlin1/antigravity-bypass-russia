use native_tls::TlsConnector;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

pub const PROBE_BUDGET: Duration = Duration::from_millis(4500);
pub const PROBE_RETRY_BUDGET: Duration = Duration::from_millis(8000);
const HTTP_HEADER_LIMIT: usize = 64 * 1024;
#[cfg(windows)]
const BROWSER_HEADER_LIMIT: usize = 64 * 1024;

/// The same certificate/HTTP probe is used by the resolver and the CONNECT proxy.
/// The socket is consumed: the real client always receives a fresh, unmodified tunnel.
pub fn probe_connected(stream: TcpStream, host: &str, deadline: Instant) -> Result<u16, String> {
    let connector = TlsConnector::new().map_err(|e| e.to_string())?;
    probe_with_connector(stream, host, deadline, &connector)
}

fn probe_with_connector(
    stream: TcpStream,
    host: &str,
    deadline: Instant,
    connector: &TlsConnector,
) -> Result<u16, String> {
    let header = probe_response(
        stream,
        host,
        "HEAD /",
        deadline,
        connector,
        HTTP_HEADER_LIMIT,
        b"\r\n",
    )?;
    let status = parse_http_status(&header)?;
    if status < 500 {
        Ok(status)
    } else {
        Err(format!("HTTP {status}"))
    }
}

#[cfg(windows)]
pub(super) fn probe_browser_connected(
    stream: TcpStream,
    host: &str,
    path: &str,
    deadline: Instant,
) -> Result<(), String> {
    let connector = TlsConnector::new().map_err(|e| e.to_string())?;
    let header = probe_response(
        stream,
        host,
        &format!("GET {path}"),
        deadline,
        &connector,
        BROWSER_HEADER_LIMIT,
        b"\r\n\r\n",
    )?;
    let status = parse_http_status(&header)?;
    if !(200..400).contains(&status) {
        return Err(format!("Страница отвечает HTTP {status}"));
    }
    if (300..400).contains(&status)
        && String::from_utf8_lossy(&header).lines().any(|line| {
            line.split_once(':').is_some_and(|(field, value)| {
                field.eq_ignore_ascii_case("location")
                    && value.split('?').next().is_some_and(|path| {
                        path.contains("/sorry") || path.contains("/available-regions")
                    })
            })
        })
    {
        return Err("Страница перенаправила на проверку доступа".into());
    }
    Ok(())
}

/// A blocking socket whose every read and write waits at most until the
/// shared deadline. Unlike polling a non-blocking socket every 2 ms, the
/// thread sleeps in the kernel until data arrives or the time is up.
struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> std::io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            // Reported like an expired socket timeout; callers check the deadline.
            .ok_or_else(|| std::io::ErrorKind::WouldBlock.into())
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_write_timeout(Some(left))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A socket timeout surfaces as WouldBlock on Unix and TimedOut on Windows.
fn timed_out(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

fn probe_response(
    stream: TcpStream,
    host: &str,
    method_and_path: &str,
    deadline: Instant,
    connector: &TlsConnector,
    header_limit: usize,
    terminator: &[u8],
) -> Result<Vec<u8>, String> {
    if Instant::now() >= deadline {
        return Err("TLS: общий срок проверки истёк".into());
    }
    stream.set_nonblocking(false).map_err(|e| e.to_string())?;
    let mut handshake = connector.connect(host, DeadlineStream { stream, deadline });
    let mut tls = loop {
        if Instant::now() >= deadline {
            return Err("TLS: общий срок проверки истёк".into());
        }
        match handshake {
            Ok(tls) => break tls,
            Err(native_tls::HandshakeError::Failure(e)) => {
                if Instant::now() >= deadline {
                    return Err("TLS: общий срок проверки истёк".into());
                }
                return Err(format!("TLS/certificate: {e}"));
            }
            // A read or write waited until its timeout; retry within the deadline.
            Err(native_tls::HandshakeError::WouldBlock(mid)) => handshake = mid.handshake(),
        }
    };
    let request =
        format!("{method_and_path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut sent = 0;
    while sent < request.len() {
        if Instant::now() >= deadline {
            return Err("HTTP write: timeout".into());
        }
        match tls.write(&request.as_bytes()[sent..]) {
            Ok(0) => return Err("HTTP write: EOF".into()),
            Ok(n) => sent += n,
            Err(e) if timed_out(&e) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    // Incremental parsing also enforces the total deadline for a trickling peer.
    let mut header = Vec::new();
    let mut buffer = [0u8; 1024];
    let overlap = terminator.len().saturating_sub(1);
    while header.len() < header_limit {
        if Instant::now() >= deadline {
            return Err("HTTP header: timeout".into());
        }
        let remaining = (header_limit - header.len()).min(buffer.len());
        match tls.read(&mut buffer[..remaining]) {
            Ok(0) => return Err("HTTP header: EOF".into()),
            Ok(bytes) => {
                let start = header.len().saturating_sub(overlap);
                header.extend_from_slice(&buffer[..bytes]);
                if let Some(end) = memchr::memmem::find(&header[start..], terminator) {
                    header.truncate(start + end + terminator.len());
                    return Ok(header);
                }
            }
            Err(e) if timed_out(&e) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(format!("HTTP header exceeds {} KiB", header_limit / 1024))
}

/// Returns whether `error` indicates a transient TLS or HTTP timeout after TCP
/// connectivity was established (slow/VPN link jitter), worth one adaptive retry
/// with a longer budget. Permanent errors (certificate verification failures,
/// TLS alerts/resets, HTTP 5xx, or dead TCP connect timeouts) are NOT retried.
fn is_transient_tls_timeout(error: &str) -> bool {
    error.starts_with("TLS: общий срок проверки истёк")
        || error == "HTTP write: timeout"
        || error == "HTTP header: timeout"
}

fn is_diagnostic_tls_timeout(error: &str) -> bool {
    is_transient_tls_timeout(error) || error.starts_with("TCP/TLS/HTTP: общий срок проверки истёк")
}

fn probe_ip_with_retry<F>(
    initial_budget: Duration,
    retry_budget: Duration,
    mut attempt: F,
) -> Result<u128, String>
where
    F: FnMut(Instant) -> Result<u16, String>,
{
    let start = Instant::now();
    match attempt(start + initial_budget) {
        Ok(_) => Ok(start.elapsed().as_millis().max(1)),
        Err(error) if is_transient_tls_timeout(&error) => {
            let retry_start = Instant::now();
            attempt(retry_start + retry_budget)?;
            Ok(start.elapsed().as_millis().max(1))
        }
        Err(error) => Err(error),
    }
}

pub fn probe_ip(addr: SocketAddr, host: &str) -> Result<u128, String> {
    probe_ip_with_retry(PROBE_BUDGET, PROBE_RETRY_BUDGET, |deadline| {
        probe_address(addr, host, deadline)
    })
}

fn probe_address(addr: SocketAddr, host: &str, deadline: Instant) -> Result<u16, String> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or("TCP/TLS/HTTP: общий срок проверки истёк")?;
    let stream = TcpStream::connect_timeout(&addr, left).map_err(|e| format!("TCP: {e}"))?;
    probe_connected(stream, host, deadline)
}

#[derive(Debug, Default)]
pub struct ConnReport {
    pub host: String,
    pub resolved: Vec<String>,
    pub connected: Option<String>,
    pub latency_ms: u128,
    pub used_ipv6: bool,
    pub looks_like_google: bool,
    pub http_status: Option<u16>,
    pub error: Option<String>,
}

fn parse_http_status(header: &[u8]) -> Result<u16, String> {
    let line = header
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let mut fields = std::str::from_utf8(line)
        .map_err(|_| "HTTP: invalid status line")?
        .split_whitespace();
    if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err("HTTP: invalid status line".into());
    }
    fields
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|status| (200..=599).contains(status))
        .ok_or_else(|| "HTTP: invalid final status".into())
}

const DIAGNOSTIC_BUDGET: Duration = PROBE_BUDGET;

pub fn probe_host(host: &str) -> ConnReport {
    probe_hosts(&[host]).remove(0)
}

pub fn probe_all() -> Vec<ConnReport> {
    probe_hosts(super::provider::NRPT_AGENT)
}

fn probe_hosts(hosts: &[&str]) -> Vec<ConnReport> {
    probe_hosts_adaptive(
        hosts,
        DIAGNOSTIC_BUDGET,
        PROBE_RETRY_BUDGET,
        |host| {
            (host, 443)
                .to_socket_addrs()
                .map(|addresses| addresses.collect())
                .map_err(|error| format!("DNS: {error}"))
        },
        probe_address,
    )
}

/// Runs diagnostic probes in parallel within `initial_budget`, then performs at
/// most one adaptive retry with `retry_budget` ONLY for hosts that resolved DNS
/// cleanly but hit a transient TLS/HTTP timeout (#105, #89, #23).
fn probe_hosts_adaptive<R, P>(
    hosts: &[&str],
    initial_budget: Duration,
    retry_budget: Duration,
    resolve: R,
    probe: P,
) -> Vec<ConnReport>
where
    R: Fn(&str) -> Result<Vec<SocketAddr>, String> + Send + Sync + 'static,
    P: Fn(SocketAddr, &str, Instant) -> Result<u16, String> + Send + Sync + 'static,
{
    let resolve = Arc::new(resolve);
    let probe = Arc::new(probe);
    let mut reports = probe_hosts_with(
        hosts,
        initial_budget,
        {
            let resolve = Arc::clone(&resolve);
            move |host| resolve(host)
        },
        {
            let probe = Arc::clone(&probe);
            move |addr, host, deadline| probe(addr, host, deadline)
        },
    );
    let retry_indices: Vec<usize> = reports
        .iter()
        .enumerate()
        .filter_map(|(index, report)| {
            let transient = report
                .error
                .as_deref()
                .is_some_and(is_diagnostic_tls_timeout);
            (transient && !report.resolved.is_empty()).then_some(index)
        })
        .collect();
    if retry_indices.is_empty() {
        return reports;
    }
    let retry_hosts: Vec<&str> = retry_indices.iter().map(|&idx| hosts[idx]).collect();
    let retried = probe_hosts_with(
        &retry_hosts,
        retry_budget,
        move |host| resolve(host),
        move |addr, host, deadline| probe(addr, host, deadline),
    );
    for (idx, report) in retry_indices.into_iter().zip(retried) {
        reports[idx] = report;
    }
    reports
}

fn probe_until(
    host: &str,
    started: Instant,
    deadline: Instant,
    resolve: &impl Fn(&str) -> Result<Vec<SocketAddr>, String>,
    probe: &impl Fn(SocketAddr, &str, Instant) -> Result<u16, String>,
    resolved: impl Fn(Vec<String>),
) -> ConnReport {
    let mut report = ConnReport {
        host: host.into(),
        ..Default::default()
    };
    if Instant::now() >= deadline {
        report.error = Some("DNS: общий срок проверки истёк".into());
        return report;
    }
    let addrs = match resolve(host) {
        Ok(addresses) => addresses,
        Err(error) => {
            report.error = Some(error);
            return report;
        }
    };
    report.resolved = addrs.iter().map(|a| a.ip().to_string()).collect();
    resolved(report.resolved.clone());
    // A platform lookup may finish after its caller has timed out. It must not
    // start a late TCP/TLS connection or extend the original shared deadline.
    if Instant::now() >= deadline {
        report.error = Some("DNS: общий срок проверки истёк".into());
        return report;
    }
    let mut last_error = "DNS: нет A/AAAA".to_string();
    for addr in addrs {
        if Instant::now() >= deadline {
            last_error = "TCP/TLS/HTTP: общий срок проверки истёк".into();
            break;
        }
        let result = probe(addr, host, deadline);
        match result {
            Ok(status) => {
                report.http_status = Some(status);
                report.latency_ms = started.elapsed().as_millis();
                report.connected = Some(addr.to_string());
                report.used_ipv6 = addr.is_ipv6();
                report.looks_like_google = super::resolvers::looks_google(&addr.ip());
                if status >= 500 {
                    report.error = Some(format!("HTTP {status}: сервер недоступен"));
                }
                return report;
            }
            Err(e) => last_error = e,
        }
    }
    report.error = Some(last_error);
    report
}

enum ProbeMessage {
    Resolved(usize, Vec<String>),
    Complete(usize, ConnReport),
}

/// getaddrinfo and platform trust-store calls cannot be cancelled portably.
/// Workers may finish later, but collection never joins them or waits beyond
/// this one deadline. Completed hosts and already resolved addresses are kept.
fn probe_hosts_with(
    hosts: &[&str],
    budget: Duration,
    resolve: impl Fn(&str) -> Result<Vec<SocketAddr>, String> + Send + Sync + 'static,
    probe: impl Fn(SocketAddr, &str, Instant) -> Result<u16, String> + Send + Sync + 'static,
) -> Vec<ConnReport> {
    let started = Instant::now();
    let deadline = started + budget;
    let resolve = Arc::new(resolve);
    let probe = Arc::new(probe);
    let (tx, rx) = mpsc::channel();
    let mut reports: Vec<_> = hosts
        .iter()
        .map(|host| ConnReport {
            host: (*host).into(),
            ..Default::default()
        })
        .collect();
    let mut finished = vec![false; hosts.len()];
    let mut remaining = hosts.len();
    for (index, host) in hosts.iter().enumerate() {
        if Instant::now() >= deadline {
            break;
        }
        let host = (*host).to_owned();
        let resolve = Arc::clone(&resolve);
        let probe = Arc::clone(&probe);
        let tx = tx.clone();
        if let Err(error) = std::thread::Builder::new()
            .name("antigravity-diagnostics".into())
            .spawn(move || {
                let report =
                    probe_until(&host, started, deadline, &*resolve, &*probe, |addresses| {
                        let _ = tx.send(ProbeMessage::Resolved(index, addresses));
                    });
                let _ = tx.send(ProbeMessage::Complete(index, report));
            })
        {
            reports[index].error = Some(format!("Не удалось запустить проверку: {error}"));
            finished[index] = true;
            remaining -= 1;
        }
    }
    drop(tx);
    let mut interrupted = false;
    while remaining > 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match rx.recv_timeout(left) {
            Ok(ProbeMessage::Resolved(index, addresses)) => reports[index].resolved = addresses,
            Ok(ProbeMessage::Complete(index, report)) => {
                reports[index] = report;
                finished[index] = true;
                remaining -= 1;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                interrupted = true;
                break;
            }
        }
    }
    for (report, finished) in reports.iter_mut().zip(finished) {
        if !finished {
            report.latency_ms = started.elapsed().as_millis();
            report.error = Some(if interrupted {
                "Проверка прервана".into()
            } else if report.resolved.is_empty() {
                "DNS: общий срок проверки истёк".into()
            } else {
                "TCP/TLS/HTTP: общий срок проверки истёк".into()
            });
        }
    }
    reports
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn diagnostic_deadline_keeps_fast_results_and_resolved_addresses_without_joining_stalled_workers(
    ) {
        let started = Instant::now();
        let reports = probe_hosts_with(
            &["slow-dns.invalid", "fast.invalid", "slow-tls.invalid"],
            Duration::from_millis(80),
            |host| {
                if host == "slow-dns.invalid" {
                    std::thread::sleep(Duration::from_millis(400));
                }
                Ok(vec!["192.0.2.1:443".parse().unwrap()])
            },
            |_, host, _| {
                if host == "slow-tls.invalid" {
                    std::thread::sleep(Duration::from_millis(400));
                }
                Ok(401)
            },
        );
        assert!(started.elapsed() < Duration::from_millis(300));
        assert_eq!(
            reports.iter().map(|r| r.host.as_str()).collect::<Vec<_>>(),
            ["slow-dns.invalid", "fast.invalid", "slow-tls.invalid"]
        );
        assert!(reports[0].error.as_ref().unwrap().starts_with("DNS:"));
        assert!(reports[0].resolved.is_empty());
        assert_eq!(reports[1].http_status, Some(401));
        assert!(reports[1].error.is_none());
        assert_eq!(reports[2].resolved, ["192.0.2.1"]);
        assert!(reports[2]
            .error
            .as_ref()
            .unwrap()
            .starts_with("TCP/TLS/HTTP:"));
    }

    #[test]
    fn diagnostics_do_not_start_tls_after_a_late_lookup_or_an_expired_address_budget() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let started = Instant::now();
        let report = probe_until(
            "late.invalid",
            started,
            started + Duration::from_millis(10),
            &|_| {
                std::thread::sleep(Duration::from_millis(30));
                Ok(vec!["192.0.2.1:443".parse().unwrap()])
            },
            &|_, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(200)
            },
            |_| {},
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(report.error.unwrap().starts_with("DNS:"));

        let started = Instant::now();
        let report = probe_until(
            "addresses.invalid",
            started,
            started + Duration::from_millis(10),
            &|_| {
                Ok(vec![
                    "192.0.2.1:443".parse().unwrap(),
                    "192.0.2.2:443".parse().unwrap(),
                ])
            },
            &|_, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(30));
                Err("TCP: timed out".into())
            },
            |_| {},
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(report.error.unwrap().contains("срок проверки истёк"));
    }

    #[test]
    fn stalled_lookups_do_not_block_collection_and_zero_budget_starts_no_work() {
        // Keep lookups blocked until collection has returned. The watchdog only
        // detects a stuck collector; scheduler delays must not decide success.
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let worker_gate = Arc::clone(&gate);
        let (done_tx, done_rx) = mpsc::channel();
        let collector = std::thread::spawn(move || {
            let reports = probe_hosts_with(
                &["one.invalid", "two.invalid", "three.invalid"],
                Duration::from_millis(80),
                move |_| {
                    let (released, wake) = &*worker_gate;
                    drop(
                        wake.wait_while(released.lock().unwrap(), |ready| !*ready)
                            .unwrap(),
                    );
                    Ok(vec![])
                },
                |_, _, _| panic!("An expired DNS lookup must not start TLS"),
            );
            let _ = done_tx.send(reports);
        });
        let result = done_rx.recv_timeout(Duration::from_secs(10));
        // Release workers even on failure, so a broken implementation does not
        // leave the test process waiting for its own fixture.
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        collector.join().unwrap();
        let reports = result.expect("Collection must finish while DNS workers are blocked");
        assert!(reports
            .iter()
            .all(|report| report.error.as_ref().unwrap().starts_with("DNS:")));
        let reports = probe_hosts_with(
            &["no-work.invalid"],
            Duration::ZERO,
            |_| panic!("No DNS without a remaining budget"),
            |_, _, _| panic!("No TLS without a remaining budget"),
        );
        assert!(reports[0]
            .error
            .as_ref()
            .unwrap()
            .contains("срок проверки истёк"));
    }

    #[test]
    fn diagnostic_workers_receive_the_same_original_deadline() {
        let deadlines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let worker_deadlines = Arc::clone(&deadlines);
        let reports = probe_hosts_with(
            &["one.invalid", "two.invalid", "three.invalid"],
            Duration::from_secs(10),
            |_| Ok(vec!["192.0.2.1:443".parse().unwrap()]),
            move |_, _, deadline| {
                worker_deadlines.lock().unwrap().push(deadline);
                Ok(401)
            },
        );
        assert!(reports.iter().all(|report| report.http_status == Some(401)));
        let deadlines = deadlines.lock().unwrap();
        assert_eq!(deadlines.len(), reports.len());
        assert!(deadlines.iter().all(|deadline| *deadline == deadlines[0]));
    }

    // Generate a short-lived localhost identity for this test process only.
    // No OS trust changes, committed private key, or future expiry date to maintain.
    pub(crate) fn identity() -> &'static (Vec<u8>, Vec<u8>) {
        static IDENTITY: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
        IDENTITY.get_or_init(|| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
            let now = time::OffsetDateTime::now_utc();
            params.not_before = now - time::Duration::days(1);
            params.not_after = now + time::Duration::days(14);
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            let cert = params.self_signed(&key).unwrap();
            (cert.der().to_vec(), key.serialize_der())
        })
    }
    pub(crate) fn server(
        reply: Vec<u8>,
        delay: Duration,
    ) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let cert = rustls::pki_types::CertificateDer::from(identity().0.clone());
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity().1.clone());
            let config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key.into())
                .unwrap();
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let conn = rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, socket);
            let mut request = vec![];
            let mut b = [0; 1];
            while request.len() < 8192 && !request.ends_with(b"\r\n\r\n") {
                if tls.read_exact(&mut b).is_err() {
                    return;
                }
                request.push(b[0]);
            }
            let length = String::from_utf8_lossy(&request)
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|n| n.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if length > 65_535 {
                return;
            }
            if tls.read_exact(&mut vec![0; length]).is_err() {
                return;
            }
            for chunk in reply.chunks(3) {
                if tls.write_all(chunk).and_then(|_| tls.flush()).is_err() {
                    break;
                }
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
            }
        });
        (addr, handle)
    }
    #[test]
    fn real_tls_fragmented_http_and_total_deadline_are_checked_without_os_trust_changes() {
        let cert = native_tls::Certificate::from_der(&identity().0).unwrap();
        let trusted = TlsConnector::builder()
            .add_root_certificate(cert)
            .build()
            .unwrap();
        for status in [401, 503] {
            let (addr, server) = server(
                format!("HTTP/1.1 {status} Test\r\nX: y\r\n\r\n").into_bytes(),
                Duration::ZERO,
            );
            let result = probe_with_connector(
                TcpStream::connect(addr).unwrap(),
                "localhost",
                Instant::now() + Duration::from_secs(3),
                &trusted,
            );
            assert_eq!(result.is_ok(), status == 401, "{result:?}");
            server.join().unwrap();
        }
        let (addr, server) = server(b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), Duration::ZERO);
        assert!(probe_with_connector(
            TcpStream::connect(addr).unwrap(),
            "wrong-host.invalid",
            Instant::now() + Duration::from_secs(3),
            &trusted
        )
        .is_err());
        server.join().unwrap();
        let (addr, server) = self::server(
            b"HTTP/1.1 200 OK-Slow-Trickling-Status-Line\r\nLong: header-value\r\n\r\n".to_vec(),
            Duration::from_millis(70),
        );
        let start = Instant::now();
        assert!(probe_with_connector(
            TcpStream::connect(addr).unwrap(),
            "localhost",
            start + Duration::from_millis(350),
            &trusted
        )
        .is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        server.join().unwrap();
    }
    #[test]
    fn http_status_is_distinct_from_authorization_and_rejects_invalid_lines() {
        for status in [200, 401, 403, 404, 429, 503] {
            assert_eq!(
                parse_http_status(format!("HTTP/1.1 {status} test\r\nX: y\r\n\r\n").as_bytes())
                    .unwrap(),
                status
            );
        }
        for header in [
            "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.1 099 x\r\n\r\n",
            "garbage\r\n\r\n",
        ] {
            assert!(parse_http_status(header.as_bytes()).is_err(), "{header}");
        }
    }

    #[test]
    fn adaptive_tls_retry_retries_once_on_transient_timeout_and_skips_permanent_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1) Transient TLS timeout succeeds on the single adaptive retry with a larger budget.
        let mut attempts = 0usize;
        let mut budgets = Vec::new();
        let ms = probe_ip_with_retry(
            Duration::from_millis(45),
            Duration::from_millis(80),
            |deadline| {
                attempts += 1;
                budgets.push(deadline.saturating_duration_since(Instant::now()));
                if attempts == 1 {
                    Err("TLS: общий срок проверки истёк".into())
                } else {
                    Ok(200)
                }
            },
        )
        .unwrap();
        assert_eq!(attempts, 2);
        assert!(ms >= 1);
        assert!(budgets[1] > budgets[0]);

        // 2) Permanent errors (cert error, HTTP 502, dead TCP timeout) do NOT retry.
        for permanent in [
            "TLS/certificate: certificate verify failed",
            "HTTP 502",
            "TCP: connection timed out",
        ] {
            let mut calls = 0usize;
            let err = probe_ip_with_retry(
                Duration::from_millis(45),
                Duration::from_millis(80),
                |_| {
                    calls += 1;
                    Err(permanent.into())
                },
            )
            .unwrap_err();
            assert_eq!(calls, 1, "should not retry permanent error: {permanent}");
            assert_eq!(err, permanent);
        }

        // 3) Second consecutive timeout stops after 2 attempts total (never loops).
        let mut calls = 0usize;
        assert!(probe_ip_with_retry(
            Duration::from_millis(20),
            Duration::from_millis(40),
            |_| {
                calls += 1;
                Err("HTTP header: timeout".into())
            }
        )
        .is_err());
        assert_eq!(calls, 2);

        // 4) Diagnostic adaptive retry retries ONLY hosts that resolved DNS and hit TLS timeout.
        let fast_calls = Arc::new(AtomicUsize::new(0));
        let slow_calls = Arc::new(AtomicUsize::new(0));
        let cert_calls = Arc::new(AtomicUsize::new(0));
        let f_c = Arc::clone(&fast_calls);
        let s_c = Arc::clone(&slow_calls);
        let c_c = Arc::clone(&cert_calls);
        let reports = probe_hosts_adaptive(
            &["fast.invalid", "jitter.invalid", "badcert.invalid"],
            Duration::from_millis(60),
            Duration::from_millis(200),
            |_| Ok(vec!["192.0.2.1:443".parse().unwrap()]),
            move |_, host, _| match host {
                "fast.invalid" => {
                    f_c.fetch_add(1, Ordering::SeqCst);
                    Ok(200)
                }
                "jitter.invalid" => {
                    let n = s_c.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Err("TLS: общий срок проверки истёк".into())
                    } else {
                        Ok(401)
                    }
                }
                _ => {
                    c_c.fetch_add(1, Ordering::SeqCst);
                    Err("TLS/certificate: untrusted".into())
                }
            },
        );
        assert_eq!(fast_calls.load(Ordering::SeqCst), 1);
        assert_eq!(slow_calls.load(Ordering::SeqCst), 2);
        assert_eq!(cert_calls.load(Ordering::SeqCst), 1);
        assert!(reports[0].error.is_none());
        assert_eq!(reports[1].http_status, Some(401));
        assert!(reports[1].error.is_none());
        assert!(reports[2].error.as_deref().unwrap().contains("untrusted"));
    }

    #[test]
    fn probe_succeeds_with_large_gemini_csp_headers_over_28_kib() {
        let cert = native_tls::Certificate::from_der(&identity().0).unwrap();
        let trusted = TlsConnector::builder()
            .add_root_certificate(cert)
            .build()
            .unwrap();

        // Simulate gemini.google.com returning >28 KiB of Content-Security-Policy headers.
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Security-Policy: ".to_vec();
        reply.extend(std::iter::repeat_n(b'a', 30 * 1024));
        reply.extend_from_slice(b"\r\nX-Extra: ok\r\n\r\n");
        assert!(reply.len() > 28 * 1024);

        let (addr, server) = self::server(reply.clone(), Duration::ZERO);
        let status = probe_with_connector(
            TcpStream::connect(addr).unwrap(),
            "localhost",
            Instant::now() + Duration::from_secs(3),
            &trusted,
        )
        .expect("probe_with_connector should stop after the status line and ignore >28 KiB CSP");
        assert_eq!(status, 200);
        server.join().unwrap();

        // Even full-header reading (used by browser probes) handles >28 KiB up to 64 KiB.
        let (addr, server) = self::server(reply, Duration::ZERO);
        let full = probe_response(
            TcpStream::connect(addr).unwrap(),
            "localhost",
            "GET /",
            Instant::now() + Duration::from_secs(3),
            &trusted,
            HTTP_HEADER_LIMIT,
            b"\r\n\r\n",
        )
        .expect("64 KiB header limit should accept >28 KiB headers");
        assert_eq!(parse_http_status(&full).unwrap(), 200);
        server.join().unwrap();
    }
}
