//! Strictly telemetry-free, non-blocking release update check.
//!
//! Sends at most one `HEAD /releases/latest` request (without following
//! redirects) every 24 hours, parses the `Location` header for `.../tag/vX.Y.Z`,
//! and compares it against `env!("CARGO_PKG_VERSION")`.
//!
//! Privacy & safety guarantees:
//! - No PII, no machine/user ID, no OS/architecture/version headers.
//! - Generic minimal User-Agent only.
//! - Opt-out via `"check_updates": false` in `network.json` or `ABR_NO_UPDATE_CHECK=1`.
//! - Automatically skipped in CI (`CI=true`), forwarder mode, and unit tests.
//! - Short 1800ms timeout; never blocks startup or fails offline.

use crate::net::config;
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const RELEASES_LATEST_URL: &str =
    "https://github.com/vezlin1/antigravity-bypass-russia/releases/latest";
pub const RELEASES_PAGE_URL: &str =
    "https://github.com/vezlin1/antigravity-bypass-russia/releases";
pub const CACHE_FILE_NAME: &str = "update-check.json";
pub const CACHE_TTL_SECS: u64 = 24 * 60 * 60;
pub const CHECK_TIMEOUT: Duration = Duration::from_millis(1800);
pub const NO_UPDATE_CHECK_ENV: &str = "ABR_NO_UPDATE_CHECK";

/// Minimal generic User-Agent carrying zero OS, architecture, host, user, or app version data.
const GENERIC_USER_AGENT: &str = "Mozilla/5.0";

static STARTED: OnceLock<()> = OnceLock::new();
static CACHED_RESULT: Mutex<Option<UpdateInfo>> = Mutex::new(None);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckCache {
    pub checked_at_unix: u64,
    pub latest_version: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        // Strip optional build metadata (+...) per SemVer 2.0.0.
        let without_build = without_v.split('+').next()?.trim();
        let (core, pre) = match without_build.split_once('-') {
            Some((core, pre)) if !pre.is_empty() => (core, Some(pre.to_owned())),
            Some(_) => return None,
            None => (without_build, None),
        };
        if let Some(pre_str) = &pre {
            if pre_str.len() > 64
                || pre_str.split('.').any(|part| {
                    part.is_empty()
                        || !part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return None;
            }
        }
        let mut parts = core.split('.');
        let major = parse_numeric_part(parts.next()?)?;
        let minor = parse_numeric_part(parts.next()?)?;
        let patch = parse_numeric_part(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    pub fn canonical_string(&self) -> String {
        match &self.pre {
            Some(pre) => format!("{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => format!("{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

fn parse_numeric_part(part: &str) -> Option<u64> {
    if part.is_empty() || part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse().ok()
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut a_parts = a.split('.');
    let mut b_parts = b.split('.');
    loop {
        match (a_parts.next(), b_parts.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ap), Some(bp)) => {
                let ord = match (ap.parse::<u64>(), bp.parse::<u64>()) {
                    (Ok(an), Ok(bn)) => an.cmp(&bn),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => ap.cmp(bp),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Returns `true` iff `latest` is a valid SemVer strictly newer than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (SemVer::parse(current), SemVer::parse(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Extracts a validated SemVer version string from a GitHub `Location` redirect
/// header such as `https://github.com/.../releases/tag/v3.2.0`.
pub fn parse_location_tag(location: &str) -> Option<String> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    let without_query = trimmed.split(['?', '#']).next()?.trim_end_matches('/');
    let lower = without_query.to_ascii_lowercase();
    let idx = lower.rfind("/tag/")?;
    let raw_tag = &without_query[idx + "/tag/".len()..];
    if raw_tag.is_empty() || raw_tag.contains('/') {
        return None;
    }
    let parsed = SemVer::parse(raw_tag)?;
    Some(parsed.canonical_string())
}

fn env_flag_truthy(value: Option<&str>) -> bool {
    value.is_some_and(|raw| {
        let trimmed = raw.trim();
        !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("0")
            && !trimmed.eq_ignore_ascii_case("false")
            && !trimmed.eq_ignore_ascii_case("no")
            && !trimmed.eq_ignore_ascii_case("off")
    })
}

pub fn env_disables_check_with(abr_no_update: Option<&str>, ci: Option<&str>) -> bool {
    env_flag_truthy(abr_no_update) || env_flag_truthy(ci)
}

pub fn is_check_enabled_with(
    config_check_updates: bool,
    abr_no_update: Option<&str>,
    ci: Option<&str>,
    is_forwarder: bool,
) -> bool {
    config_check_updates && !is_forwarder && !env_disables_check_with(abr_no_update, ci)
}

pub fn is_check_enabled() -> bool {
    if cfg!(test) {
        return false;
    }
    let is_forwarder =
        crate::system::env::args().any(|arg| arg == crate::system::service::FORWARDER_FLAG);
    let config_enabled = config::load().map_or(true, |cfg| cfg.check_updates);
    let no_check = std::env::var(NO_UPDATE_CHECK_ENV).ok();
    let ci = std::env::var("CI").ok();
    is_check_enabled_with(
        config_enabled,
        no_check.as_deref(),
        ci.as_deref(),
        is_forwarder,
    )
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn cache_path() -> PathBuf {
    config::directory().join(CACHE_FILE_NAME)
}

pub fn is_cache_fresh(cache: &UpdateCheckCache, now_unix: u64) -> bool {
    if cache.checked_at_unix == 0 {
        return false;
    }
    if cache.checked_at_unix > now_unix.saturating_add(300) {
        return false;
    }
    now_unix.saturating_sub(cache.checked_at_unix) < CACHE_TTL_SECS
}

fn read_cache_at(path: &Path) -> Option<UpdateCheckCache> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() > 8 * 1024 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn write_cache_at(path: &Path, cache: &UpdateCheckCache) -> Result<(), String> {
    if path.parent() == Some(config::directory().as_path()) {
        config::ensure_directory()?;
    } else if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(cache).map_err(|e| e.to_string())?;
    crate::system::fs_utils::robust_write_file(path, &bytes)?;
    let _ = config::inherit_directory_owner(path);
    Ok(())
}

fn build_update_info(current: &str, latest: String) -> UpdateInfo {
    let update_available = is_newer_version(current, &latest);
    UpdateInfo {
        current_version: current.to_owned(),
        latest_version: latest,
        update_available,
    }
}

fn fetch_latest_version_from(url: &str, timeout: Duration) -> Option<String> {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent(GENERIC_USER_AGENT)
        .build()
        .ok()?;
    let response = client.head(url).send().ok()?;
    if !response.status().is_redirection() {
        return None;
    }
    let location = response.headers().get(reqwest::header::LOCATION)?.to_str().ok()?;
    parse_location_tag(location)
}

/// Reads update info from in-memory state or the 24h local cache without any
/// network I/O. Returns `None` when disabled or when no fresh cache exists.
pub fn cached_update_info() -> Option<UpdateInfo> {
    if !is_check_enabled() {
        return None;
    }
    if let Ok(guard) = CACHED_RESULT.lock() {
        if let Some(info) = guard.as_ref() {
            return Some(info.clone());
        }
    }
    let cache = read_cache_at(&cache_path())?;
    if !is_cache_fresh(&cache, now_unix_secs()) {
        return None;
    }
    let latest = cache.latest_version?;
    let info = build_update_info(env!("CARGO_PKG_VERSION"), latest);
    if let Ok(mut guard) = CACHED_RESULT.lock() {
        *guard = Some(info.clone());
    }
    Some(info)
}

/// Starts at most one non-blocking background update check per process.
/// Never blocks startup and never fails offline.
pub fn start_background_check() -> Option<std::thread::JoinHandle<()>> {
    if !is_check_enabled() {
        return None;
    }
    if STARTED.set(()).is_err() {
        return None;
    }
    let path = cache_path();
    let now = now_unix_secs();
    if let Some(cache) = read_cache_at(&path) {
        if is_cache_fresh(&cache, now) {
            if let Some(latest) = cache.latest_version {
                let info = build_update_info(env!("CARGO_PKG_VERSION"), latest);
                if let Ok(mut guard) = CACHED_RESULT.lock() {
                    *guard = Some(info);
                }
            }
            return None;
        }
    }
    std::thread::Builder::new()
        .name("abr-update-check".into())
        .spawn(move || {
            let Some(latest) = fetch_latest_version_from(RELEASES_LATEST_URL, CHECK_TIMEOUT) else {
                return;
            };
            let cache = UpdateCheckCache {
                checked_at_unix: now_unix_secs(),
                latest_version: Some(latest.clone()),
            };
            let _ = write_cache_at(&path, &cache);
            let info = build_update_info(env!("CARGO_PKG_VERSION"), latest);
            if let Ok(mut guard) = CACHED_RESULT.lock() {
                *guard = Some(info);
            }
        })
        .ok()
}

/// Returns `Some(UpdateInfo)` only when a newer release is known to be available.
/// Completely non-blocking (reads in-memory result or fresh local cache only).
pub fn available_update() -> Option<UpdateInfo> {
    cached_update_info().filter(|info| info.update_available)
}

/// Formats a subtle 1-line Russian update notice for the menu.
pub fn format_notice(info: &UpdateInfo) -> String {
    format!(
        "Доступна новая версия v{} (у вас v{}) — обновитесь на GitHub Releases",
        info.latest_version, info.current_version
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn parses_location_header_tags_and_rejects_malformed_urls() {
        assert_eq!(
            parse_location_tag(
                "https://github.com/vezlin1/antigravity-bypass-russia/releases/tag/v3.2.0"
            ),
            Some("3.2.0".into())
        );
        assert_eq!(
            parse_location_tag("/vezlin1/antigravity-bypass-russia/releases/tag/V3.1.1/"),
            Some("3.1.1".into())
        );
        assert_eq!(
            parse_location_tag(
                "https://github.com/vezlin1/antigravity-bypass-russia/releases/tag/v3.2.0-rc.1?utm=0#top"
            ),
            Some("3.2.0-rc.1".into())
        );
        assert_eq!(
            parse_location_tag("https://github.com/vezlin1/antigravity-bypass-russia/releases/tag/3.10.2"),
            Some("3.10.2".into())
        );
        for invalid in [
            "",
            "https://github.com/vezlin1/antigravity-bypass-russia/releases",
            "https://github.com/vezlin1/antigravity-bypass-russia/releases/tag/",
            "https://github.com/vezlin1/antigravity-bypass-russia/releases/tag/latest",
            "https://github.com/vezlin1/antigravity-bypass-russia/releases/tag/v3.1",
            "https://github.com/vezlin1/antigravity-bypass-russia/releases/tag/v3.1.0/extra",
            "https://github.com/vezlin1/antigravity-bypass-russia/releases/tag/v03.1.0",
        ] {
            assert_eq!(parse_location_tag(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn compares_semver_including_prereleases() {
        assert!(is_newer_version("3.1.0", "3.1.1"));
        assert!(is_newer_version("3.1.0", "3.2.0"));
        assert!(is_newer_version("3.1.0", "4.0.0"));
        assert!(is_newer_version("3.1.9", "3.1.10"));
        assert!(is_newer_version("3.1.0-rc.1", "3.1.0"));
        assert!(is_newer_version("3.1.0-rc.1", "3.1.0-rc.2"));
        assert!(is_newer_version("3.1.0-rc.2", "3.1.0-rc.10"));
        assert!(is_newer_version("3.1.0-alpha.1", "3.1.0-beta.1"));
        assert!(is_newer_version("v3.0.1", "v3.1.0"));

        assert!(!is_newer_version("3.1.0", "3.1.0"));
        assert!(!is_newer_version("3.1.0", "3.1.0-rc.1"));
        assert!(!is_newer_version("3.2.0", "3.1.9"));
        assert!(!is_newer_version("3.1.0", "3.0.1"));
        assert!(!is_newer_version("3.1.0", "invalid"));
    }

    #[test]
    fn cache_freshness_respects_24h_ttl_and_roundtrips() {
        let now = 1_760_000_000u64;
        let fresh = UpdateCheckCache {
            checked_at_unix: now - 3600,
            latest_version: Some("3.2.0".into()),
        };
        assert!(is_cache_fresh(&fresh, now));

        let exact_boundary = UpdateCheckCache {
            checked_at_unix: now - CACHE_TTL_SECS,
            latest_version: Some("3.2.0".into()),
        };
        assert!(!is_cache_fresh(&exact_boundary, now));

        let stale = UpdateCheckCache {
            checked_at_unix: now - CACHE_TTL_SECS - 10,
            latest_version: Some("3.2.0".into()),
        };
        assert!(!is_cache_fresh(&stale, now));

        let future_skew = UpdateCheckCache {
            checked_at_unix: now + 3600,
            latest_version: Some("3.2.0".into()),
        };
        assert!(!is_cache_fresh(&future_skew, now));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CACHE_FILE_NAME);
        write_cache_at(&path, &fresh).unwrap();
        let reloaded = read_cache_at(&path).unwrap();
        assert_eq!(reloaded, fresh);
    }

    #[test]
    fn opt_out_controls_skip_checks_cleanly() {
        assert!(is_check_enabled_with(true, None, None, false));
        assert!(is_check_enabled_with(true, Some("0"), Some("false"), false));
        assert!(!is_check_enabled_with(false, None, None, false));
        assert!(!is_check_enabled_with(true, Some("1"), None, false));
        assert!(!is_check_enabled_with(true, Some("true"), None, false));
        assert!(!is_check_enabled_with(true, None, Some("true"), false));
        assert!(!is_check_enabled_with(true, None, Some("1"), false));
        assert!(!is_check_enabled_with(true, None, None, true));
    }

    #[test]
    fn head_request_does_not_follow_redirects_and_sends_no_telemetry_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            let response = concat!(
                "HTTP/1.1 302 Found\r\n",
                "Location: https://github.com/vezlin1/antigravity-bypass-russia/releases/tag/v3.2.0\r\n",
                "Content-Length: 0\r\n",
                "Connection: close\r\n",
                "\r\n"
            );
            let _ = stream.write_all(response.as_bytes());
            request
        });

        let url = format!("http://{addr}/releases/latest");
        let latest = fetch_latest_version_from(&url, Duration::from_secs(2));
        let request = server.join().unwrap();

        assert_eq!(latest.as_deref(), Some("3.2.0"));
        assert!(
            request.starts_with("HEAD /releases/latest HTTP/"),
            "expected HEAD request, got: {request}"
        );
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("user-agent: mozilla/5.0\r\n"),
            "unexpected headers: {request}"
        );
        for forbidden in [
            env!("CARGO_PKG_VERSION"),
            "antigravity",
            "windows",
            "macos",
            "linux",
            "x86_64",
            "aarch64",
        ] {
            assert!(
                !lower.contains(&forbidden.to_ascii_lowercase()),
                "telemetry token {forbidden} leaked in request: {request}"
            );
        }
    }
}
