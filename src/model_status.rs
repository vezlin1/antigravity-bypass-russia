//! Passive, bounded inspection of recent language-server logs. Never exports log text.
use serde::Serialize;
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FRESH_SECONDS: i64 = 15 * 60;
const DIAGNOSTIC_FRESH_SECONDS: i64 = 60 * 60;
const TAIL_BYTES: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Disabled,
    NoLogs,
    NoRecentEvents,
    Unreadable,
    StreamStarted,
    RegionBlocked,
    AccountIneligible,
    VerificationRequired,
    LicenseRequired,
    DeadLocalProxy,
    RateLimited,
    RequestFailed,
}

impl State {
    pub fn is_account_restriction(self) -> bool {
        matches!(
            self,
            Self::LicenseRequired | Self::VerificationRequired | Self::AccountIneligible
        )
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Observation {
    pub state: State,
    pub observed_at: Option<i64>,
    pub last_failure: Option<Event>,
    pub files_checked: usize,
    pub partial: bool,
    pub completion_confirmed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub state: State,
    pub timestamp: i64,
}

impl Observation {
    fn empty(state: State) -> Self {
        Self {
            state,
            observed_at: None,
            last_failure: None,
            files_checked: 0,
            partial: false,
            completion_confirmed: false,
        }
    }
    pub fn label(&self) -> &'static str {
        match self.state {
            State::Disabled => "Наблюдение отключено",
            State::NoLogs => "Журналы не найдены",
            State::NoRecentEvents => "Нет свежих событий",
            State::Unreadable => "Журналы недоступны",
            State::StreamStarted => "В журнале: начало ответа",
            State::RegionBlocked => "В журнале: отказ по региону",
            State::AccountIneligible => "В журнале: аккаунт не допущен (не баг)",
            State::VerificationRequired => "В журнале: нужна верификация (аккаунт)",
            State::LicenseRequired => "В журнале: лицензия #3501 (не баг)",
            State::DeadLocalProxy => "В журнале: мёртвый локальный прокси",
            State::RateLimited => "В журнале: достигнут лимит запросов",
            State::RequestFailed => "В журнале: ошибка запроса",
        }
    }
    pub fn warning(&self) -> bool {
        matches!(
            self.state,
            State::Unreadable
                | State::RegionBlocked
                | State::AccountIneligible
                | State::VerificationRequired
                | State::LicenseRequired
                | State::DeadLocalProxy
                | State::RateLimited
                | State::RequestFailed
        )
    }
}

pub fn snapshot() -> Observation {
    snapshot_within(FRESH_SECONDS)
}

/// Wider 60-minute lookback used by diagnostic reports `[7]` so a recent error
/// does not vanish while the user searches for help before saving the report.
pub fn snapshot_for_diagnostics() -> Observation {
    snapshot_within(DIAGNOSTIC_FRESH_SECONDS)
}

fn snapshot_within(fresh_seconds: i64) -> Observation {
    let Ok(config) = crate::net::config::load() else {
        return Observation::empty(State::Unreadable);
    };
    from_config_with_editors(&config, fresh_seconds, true)
}

#[cfg(test)]
fn from_config(config: &crate::net::config::Config) -> Observation {
    from_config_with_editors(config, FRESH_SECONDS, false)
}

fn from_config_with_editors(
    config: &crate::net::config::Config,
    fresh_seconds: i64,
    include_editor_logs: bool,
) -> Observation {
    if !config.watch_region_errors {
        return Observation::empty(State::Disabled);
    }
    let mut roots = config.log_roots.clone();
    if include_editor_logs && !roots.is_empty() {
        for root in editor_extension_log_roots() {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    scan_within(
        &roots,
        time::OffsetDateTime::now_utc().unix_timestamp(),
        local_offset(),
        fresh_seconds,
    )
}

fn editor_extension_log_roots() -> Vec<PathBuf> {
    if crate::system::env::args().any(|arg| arg == crate::system::service::FORWARDER_FLAG) {
        return Vec::new();
    }
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    #[cfg(not(windows))]
    let base = Some(
        crate::system::env::expand_env_vars("~").join(if cfg!(target_os = "macos") {
            "Library/Application Support"
        } else {
            ".config"
        }),
    )
    .filter(|p| p.is_absolute());
    let Some(base) = base else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    for product in ["Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium"] {
        let logs_dir = base.join(product).join("logs");
        roots.extend(newest_subdirs(&logs_dir, 4));
    }
    roots
}

fn newest_subdirs(dir: &Path, limit: usize) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<(SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).ok()?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
            Some((meta.modified().unwrap_or(UNIX_EPOCH), path))
        })
        .collect();
    dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    dirs.into_iter().take(limit).map(|(_, p)| p).collect()
}

// Logs without an explicit zone use the machine's current wall clock. Only a
// 15-minute window is inspected; full timestamps with an offset take precedence.
fn local_offset() -> time::UtcOffset {
    #[cfg(windows)]
    {
        use windows_sys::Win32::{Foundation::SYSTEMTIME, System::SystemInformation::GetLocalTime};
        let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
        unsafe { GetLocalTime(&mut st) };
        if let Some(wall) = date_time(
            st.wYear as i32,
            st.wMonth as u8,
            st.wDay as u8,
            st.wHour as u8,
            st.wMinute as u8,
            st.wSecond as u8,
        ) {
            let offset = wall.assume_utc().unix_timestamp()
                - time::OffsetDateTime::now_utc().unix_timestamp();
            // Calls can straddle a second boundary; time zones are whole minutes.
            if let Ok(offset) =
                time::UtcOffset::from_whole_seconds(((offset as f64 / 60.0).round() * 60.0) as i32)
            {
                return offset;
            }
        }
    }
    #[cfg(unix)]
    {
        let epoch = time::OffsetDateTime::now_utc().unix_timestamp() as libc::time_t;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if !unsafe { libc::localtime_r(&epoch, &mut tm) }.is_null() {
            if let Ok(offset) = time::UtcOffset::from_whole_seconds(tm.tm_gmtoff as i32) {
                return offset;
            }
        }
    }
    time::UtcOffset::UTC
}

fn date_time(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<time::PrimitiveDateTime> {
    Some(
        time::Date::from_calendar_date(year, month.try_into().ok()?, day)
            .ok()?
            .with_time(time::Time::from_hms(hour, minute, second).ok()?),
    )
}

fn timestamp(line: &str, now: i64, offset: time::UtcOffset) -> Option<(i64, &str)> {
    static ISO: OnceLock<regex::Regex> = OnceLock::new();
    static GO: OnceLock<regex::Regex> = OnceLock::new();
    let iso = ISO.get_or_init(|| regex::Regex::new(r"^\[?([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?(Z|[+-][0-9]{2}:?[0-9]{2})?\]?[ \t]+").unwrap());
    if let Some(c) = iso.captures(line) {
        let date = date_time(
            c[1].parse().ok()?,
            c[2].parse().ok()?,
            c[3].parse().ok()?,
            c[4].parse().ok()?,
            c[5].parse().ok()?,
            c[6].parse().ok()?,
        )?;
        let zone = if let Some(zone) = c.get(7) {
            if zone.as_str() == "Z" {
                time::UtcOffset::UTC
            } else {
                let zone = zone.as_str().replace(':', "");
                let sign = if zone.starts_with('-') { -1 } else { 1 };
                time::UtcOffset::from_hms(
                    sign * zone[1..3].parse::<i8>().ok()?,
                    sign * zone[3..5].parse::<i8>().ok()?,
                    0,
                )
                .ok()?
            }
        } else {
            offset
        };
        return Some((
            date.assume_offset(zone).unix_timestamp(),
            &line[c.get(0)?.end()..],
        ));
    }
    let go = GO.get_or_init(|| {
        regex::Regex::new(
            r"^(?:ERROR: logging before (?:google\.Init|flag\.Parse): )?[IWEF]([0-9]{2})([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?[ \t]+[0-9]+[ \t]+[^[ \t]\]]+\.go:[0-9]+\][ \t]*",
        )
        .unwrap()
    });
    let c = go.captures(line)?;
    let year = time::OffsetDateTime::from_unix_timestamp(now)
        .ok()?
        .to_offset(offset)
        .year();
    // Go logs omit the year. At New Year choose the closest plausible occurrence.
    let date = [year - 1, year, year + 1]
        .into_iter()
        .filter_map(|year| {
            Some(
                date_time(
                    year,
                    c[1].parse().ok()?,
                    c[2].parse().ok()?,
                    c[3].parse().ok()?,
                    c[4].parse().ok()?,
                    c[5].parse().ok()?,
                )?
                .assume_offset(offset)
                .unix_timestamp(),
            )
        })
        .min_by_key(|date| date.abs_diff(now))?;
    Some((date, &line[c.get(0)?.end()..]))
}

fn contains_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let len = needle.len();
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(needle) {
        let pos = start + offset;
        let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let after_ok = pos + len == bytes.len() || !bytes[pos + len].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

// The CLI can successfully fetch the plan list while refusing the only visible
// plan. A hidden personal plan or a visible business option is inconclusive.
fn cli_plan_region_refusal(message: &str) -> bool {
    if !message.starts_with("plans ") {
        return false;
    }
    let Some((_, plans)) = message.split_once("; personal ") else {
        return false;
    };
    let Some((personal, business)) = plans.split_once("), business ") else {
        return false;
    };
    personal.contains("refusal=\"your current account is not eligible for antigravity")
        && personal.contains("not currently available in your location")
        && personal.ends_with("shown=true")
        && business
            .split(';')
            .next()
            .is_some_and(|s| s.ends_with("shown=false)"))
}

fn mentions_antigravity_or_cloudcode(message: &str) -> bool {
    message.contains("antigravity")
        || message.contains("cloudcode")
        || message.contains("cloudaicompanion")
        || message.contains("aicode.googleapis.com")
        || message.contains("gemini code assist")
        || message.contains("loadcodeassist")
        || message.contains("streamgeneratecontent")
}

#[cfg(test)]
fn event(line: &str, now: i64, offset: time::UtcOffset) -> Option<Event> {
    event_within(line, now, offset, FRESH_SECONDS, false)
}

fn event_within(
    line: &str,
    now: i64,
    offset: time::UtcOffset,
    fresh_seconds: i64,
    exthost_only: bool,
) -> Option<Event> {
    // A prompt, URL, arbitrary 403, or untimestamped text is not evidence.
    let (timestamp, message) = timestamp(line, now, offset)?;
    if timestamp > now + 5 || now - timestamp > fresh_seconds {
        return None;
    }
    let message = message.to_ascii_lowercase();
    if [
        "received prompt:",
        "prompt=",
        "\"prompt\":",
        "\"messages\":",
        "request body:",
    ]
    .iter()
    .any(|marker| message.contains(marker))
    {
        return None;
    }
    if exthost_only && !mentions_antigravity_or_cloudcode(&message) {
        return None;
    }
    // Antigravity CLI reports failed model requests as "agent executor error:
    // generating and executing: …" and "Print mode: run ended with error …".
    let rpc = message.contains("streamgeneratecontent")
        || message.contains("cascade")
        || message.contains("language server")
        || message.contains("agent executor error")
        || message.contains("run ended with error")
        || message.contains("cloudaicompanion")
        || message.contains("loadcodeassist")
        || message.contains("getuserinfo")
        || message.contains("eligibility")
        // CLI 1.6.5 logs the OAuth result without a preceding RPC name.
        || message.starts_with("account ineligible: your current account is not eligible for antigravity")
        || message.contains("oauth2.googleapis.com")
        || message.contains("proxyconnect")
        || message.contains("bad gateway")
        || contains_token(&message, "502");
    let error = message.contains("error")
        || message.contains("failed")
        || message.contains("permission_denied")
        || message.contains("permissiondenied")
        || message.contains("subscription_required")
        || message.contains("not eligible")
        || message.contains("ineligible")
        || message.contains("bad gateway")
        || message.contains("connection refused")
        || message.contains("actively refused")
        || message.contains("econnrefused")
        || message.contains("#3501")
        || contains_token(&message, "502");
    let loopback = message.contains("127.0.0.1")
        || message.contains("localhost:")
        || message.contains("[::1]");
    let refused = message.contains("connection refused")
        || message.contains("actively refused")
        || message.contains("econnrefused");
    let dead_local_proxy =
        loopback && ((message.contains("proxyconnect") && (refused || error)) || (rpc && refused));
    let is_region_text = message.contains("not available in your location")
        || message.contains("not currently available in your location")
        || message.contains("not available in your region")
        || message.contains("unsupported location")
        || message.contains("user location is not supported")
        || message.contains("not supported in your region")
        || message.contains("region is not supported");
    let is_ineligible_text = message.contains("not eligible for gemini code assist")
        || message.contains("not eligible")
        || message.contains("ineligible");
    let is_verification_text = message.contains("verify your account")
        || message.contains("verification required")
        || message.contains("validation_required");
    let is_license_text = message.contains("do not have a valid license")
        || message.contains("subscription_required")
        || message.contains("subscription required")
        || message.contains("#3501");

    let state = if dead_local_proxy {
        State::DeadLocalProxy
    } else if (rpc && error && is_region_text) || cli_plan_region_refusal(&message) {
        State::RegionBlocked
    } else if rpc && error && is_ineligible_text {
        State::AccountIneligible
    } else if rpc && error && is_verification_text {
        State::VerificationRequired
    } else if error
        && (message.contains("subscription_required")
            || (rpc && is_license_text)
            || (message.contains("#3501")
                && (message.contains("license") || message.contains("product"))))
    {
        State::LicenseRequired
    } else if rpc && error && message.contains("failed_precondition") {
        State::RegionBlocked
    } else if rpc
        && error
        && (message.contains("quota exceeded")
            || message.contains("rate limit exceeded")
            || message.contains("too many requests"))
    {
        State::RateLimited
    } else if rpc && error {
        State::RequestFailed
    } else if message.contains("streamgeneratecontent") && message.contains("responseid") {
        State::StreamStarted
    } else {
        return None;
    };
    Some(Event { state, timestamp })
}

fn is_exthost_log(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    (name.ends_with(".log") || name.contains(".log."))
        && (name == "exthost.log" || name.starts_with("exthost."))
}

fn supported(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    (name.ends_with(".log") || name.contains(".log."))
        && (name.contains("language_server")
            || name.contains("language-server")
            || name.contains("antigravity")
            || name.starts_with("cli-")
            || name == "exthost.log"
            || name.starts_with("exthost."))
}

fn discover(roots: &[PathBuf], deadline: Instant) -> (Vec<(SystemTime, PathBuf)>, bool) {
    // Push in reverse so primary roots are popped first before optional editor logs.
    let mut stack: Vec<_> = roots.iter().rev().map(|p| (p.clone(), 0)).collect();
    let mut files = Vec::new();
    let mut partial = false;
    let mut visited = 0;
    while let Some((path, depth)) = stack.pop() {
        if visited >= 2048 || Instant::now() >= deadline {
            partial = true;
            break;
        }
        visited += 1;
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) => {
                partial |= e.kind() != std::io::ErrorKind::NotFound;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() && supported(&path) {
            files.push((meta.modified().unwrap_or(UNIX_EPOCH), path));
        } else if meta.is_dir() && depth < 8 {
            match fs::read_dir(&path) {
                Ok(entries) => {
                    let capacity = 2048usize.saturating_sub(visited + stack.len());
                    for (i, entry) in entries.take(capacity + 1).enumerate() {
                        if i == capacity {
                            partial = true;
                            break;
                        }
                        match entry {
                            Ok(entry) => stack.push((entry.path(), depth + 1)),
                            Err(_) => partial = true,
                        }
                    }
                }
                Err(_) => partial = true,
            }
        }
    }
    files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    if files.len() > 32 {
        files.truncate(32);
        partial = true;
    }
    (files, partial)
}

#[cfg(test)]
fn scan(roots: &[PathBuf], now: i64, offset: time::UtcOffset) -> Observation {
    scan_within(roots, now, offset, FRESH_SECONDS)
}

fn scan_within(
    roots: &[PathBuf],
    now: i64,
    offset: time::UtcOffset,
    fresh_seconds: i64,
) -> Observation {
    let deadline = Instant::now() + Duration::from_millis(800);
    let (files, partial) = discover(roots, deadline);
    let mut result = Observation::empty(if files.is_empty() {
        if partial {
            State::Unreadable
        } else {
            State::NoLogs
        }
    } else {
        State::NoRecentEvents
    });
    result.partial = partial;
    let mut remaining = 2 * 1024 * 1024u64;
    for (modified, path) in files {
        // Go timestamps omit the year. A year-old rotated file must not be
        // interpreted as today's request just because month/day/time match.
        if modified
            .duration_since(UNIX_EPOCH)
            .ok()
            .is_none_or(|t| (t.as_secs() as i64) < now - fresh_seconds)
        {
            continue;
        }
        if Instant::now() >= deadline || remaining == 0 {
            result.partial = true;
            break;
        }
        let read = || -> std::io::Result<(Vec<u8>, bool)> {
            let mut file = File::open(&path)?;
            let len = file.metadata()?.len();
            let start = len.saturating_sub(TAIL_BYTES.min(remaining));
            file.seek(SeekFrom::Start(start))?;
            let mut bytes = Vec::new();
            file.take(len - start).read_to_end(&mut bytes)?;
            Ok((bytes, start != 0))
        };
        let Ok((bytes, truncated)) = read() else {
            result.partial = true;
            continue;
        };
        remaining = remaining.saturating_sub(bytes.len() as u64);
        result.files_checked += 1;
        let exthost_only = is_exthost_log(&path);
        let text = String::from_utf8_lossy(&bytes);
        let mut lines = text.lines();
        if truncated {
            lines.next();
        }
        if !text.ends_with('\n') {
            lines.next_back();
        }
        for line in lines {
            if Instant::now() >= deadline {
                result.partial = true;
                break;
            }
            if line.len() > 16 * 1024 {
                continue;
            }
            if let Some(event) = event_within(line, now, offset, fresh_seconds, exthost_only) {
                if result.observed_at.is_none_or(|at| {
                    event.timestamp > at
                        || (event.timestamp == at && event.state != State::StreamStarted)
                }) {
                    result.state = event.state;
                    result.observed_at = Some(event.timestamp);
                }
                if event.state != State::StreamStarted
                    && result
                        .last_failure
                        .as_ref()
                        .is_none_or(|old| event.timestamp > old.timestamp)
                {
                    result.last_failure = Some(event);
                }
            }
        }
    }
    if result.files_checked == 0 && result.partial {
        result.state = State::Unreadable;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn now() -> i64 {
        date_time(2026, 9, 26, 12, 0, 0)
            .unwrap()
            .assume_utc()
            .unix_timestamp()
    }
    #[test]
    fn signals_are_recent_specific_and_never_claim_completion() {
        let parse = |s: &str| event(s, now(), time::UtcOffset::UTC).map(|e| e.state);
        assert_eq!(parse("I0926 11:59:00.123456 123 client.go:42] StreamGenerateContent ResponseID: private-id"), Some(State::StreamStarted));
        assert_eq!(parse("2026-09-26T14:59:00+03:00 [error] StreamGenerateContent: service not available in your location"), Some(State::RegionBlocked));
        assert_eq!(
            parse("2026-09-26T11:59:00Z [error] StreamGenerateContent: verify your account"),
            Some(State::VerificationRequired)
        );
        assert_eq!(
            parse("2026-09-26T11:59:00Z [error] StreamGenerateContent: quota exceeded"),
            Some(State::RateLimited)
        );
        assert_eq!(parse("2026-09-26T11:59:00Z [error] Cascade: You do not have a valid license of this product (#3501)"), Some(State::LicenseRequired));
        assert_eq!(
            parse("2026-09-26T11:59:00Z [error] Cascade: unexpected EOF"),
            Some(State::RequestFailed)
        );
        // Antigravity CLI 1.5.x (cli-*.log, glog format), as in #50 and #52.
        for cli in [
            "E0926 11:59:00.994766     692 errorreport.go:307] agent executor error: generating and executing: FAILED_PRECONDITION (code 400): User location is not supported for the API use.",
            "E0926 11:59:01.021467       1 session.go:286] Print mode: run ended with error and no response: FAILED_PRECONDITION (code 400): User location is not supported for the API use.",
        ] {
            assert_eq!(parse(cli), Some(State::RegionBlocked), "{cli}");
        }
        assert!(supported(Path::new("cli-20261118_002205.log")));
        assert!(!supported(Path::new("client-notes.txt")));
        for s in [
            "StreamGenerateContent ResponseID: old",
            "2026-09-26T11:00:00Z StreamGenerateContent ResponseID: old",
            "2026-09-26T12:10:00Z StreamGenerateContent ResponseID: future",
            "2026-09-26T11:59:00Z HTTP 403",
            "2026-09-26T11:59:00Z INFO received prompt: region is not supported",
        ] {
            assert_eq!(parse(s), None, "{s}");
        }
    }

    #[test]
    fn cli_oauth_location_refusal_is_distinct_from_account_ineligibility() {
        let parse = |s: &str| event(s, now(), time::UtcOffset::UTC).map(|e| e.state);
        let reason = "Your current account is not eligible for Antigravity, because it is not currently available in your location.";
        let header = "W0926 11:59:00.123456   123 server_oauth.go:259]";
        let refusal = format!("Account ineligible: {reason}");
        assert_eq!(
            parse(&format!("{header} {refusal}")),
            Some(State::RegionBlocked)
        );
        assert_eq!(
            parse(&format!(
                "2026-09-26T11:59:00Z [error] LoadCodeAssist: {reason}"
            )),
            Some(State::RegionBlocked)
        );
        assert_eq!(parse(&format!("{header} received prompt: {refusal}")), None);
        assert_eq!(
            parse(&format!("{header} unrelated output: {refusal}")),
            None
        );
        assert_eq!(
            parse(&format!("{header} Account ineligible: Your current account is not eligible for Antigravity.")),
            Some(State::AccountIneligible)
        );
    }

    #[test]
    fn cli_plans_session_requires_an_explicit_personal_location_refusal() {
        let parse = |s: &str| event(s, now(), time::UtcOffset::UTC).map(|e| e.state);
        let line = concat!(
            "I0926 11:59:00.123456 123 plans.go:360] Plans for a new session: status OK; ",
            "personal plan PLAN_SOURCE_STATUS_OK (err=<nil>, refusal=\"Your current account ",
            "is not eligible for Antigravity, because it is not currently available in your ",
            "location.\", shown=true), business plan PLAN_SOURCE_STATUS_OK (err=<nil>, shown=false)"
        );
        assert_eq!(parse(line), Some(State::RegionBlocked));
        for other in [
            line.replace("shown=false", "shown=true"),
            line.replace("shown=true", "shown=false"),
            line.replace("refusal=", "description="),
            line.replace("Plans for", "received prompt: Plans for"),
            line.replace("not currently available in your location", "unavailable"),
        ] {
            assert_eq!(parse(&other), None);
        }
    }

    #[test]
    fn rotation_chronology_privacy_and_disabled_config() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::net::config::Config::default();
        config.log_roots = vec![dir.path().into()];
        config.watch_region_errors = false;
        let disabled = from_config(&config);
        assert_eq!(disabled.state, State::Disabled);
        assert_eq!(disabled.files_checked, 0);
        fs::write(dir.path().join("language_server.log.1"), "2026-09-26T11:58:00Z [error] StreamGenerateContent: not available in your location token=SECRET text=PRIVATE\n").unwrap();
        fs::write(
            dir.path().join("language_server.log"),
            "2026-09-26T11:59:00Z StreamGenerateContent ResponseID: PRIVATE-ID\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("other.log"),
            "2026-09-26T12:00:00Z [error] StreamGenerateContent: failed\n",
        )
        .unwrap();
        // Make file timestamps deterministic, independent of the test machine's date.
        for file in fs::read_dir(dir.path()).unwrap() {
            File::options()
                .write(true)
                .open(file.unwrap().path())
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(now() as u64))
                .unwrap();
        }
        let observation = scan(&[dir.path().into()], now(), time::UtcOffset::UTC);
        assert_eq!(observation.state, State::StreamStarted);
        assert_eq!(
            observation.last_failure.as_ref().unwrap().state,
            State::RegionBlocked
        );
        assert!(!observation.completion_confirmed);
        let json = serde_json::to_string(&observation).unwrap();
        for secret in [
            "PRIVATE",
            "SECRET",
            "language_server",
            &dir.path().display().to_string(),
        ] {
            assert!(!json.contains(secret));
        }
        assert_eq!(
            scan(&[dir.path().into()], now() + 3600, time::UtcOffset::UTC).state,
            State::NoRecentEvents
        );
        fs::write(dir.path().join("language_server.log"), "incomplete\n").unwrap();
        assert_eq!(
            scan(&[dir.path().into()], now(), time::UtcOffset::UTC).state,
            State::RegionBlocked
        );
    }
    #[test]
    fn new_year_and_local_timezone_are_resolved() {
        let now = date_time(2027, 1, 1, 0, 1, 0)
            .unwrap()
            .assume_utc()
            .unix_timestamp();
        assert!(event(
            "I1231 23:59:00.0 1 file.go:1] StreamGenerateContent ResponseID: x",
            now,
            time::UtcOffset::UTC
        )
        .is_some());
        let offset = time::UtcOffset::from_hms(3, 0, 0).unwrap();
        assert!(event(
            "2027-01-01 03:00:00 StreamGenerateContent ResponseID: x",
            now,
            offset
        )
        .is_some());
    }

    #[test]
    fn old_rotations_partial_lines_and_logged_prompts_are_not_live_events() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("language_server.log");
        fs::write(
            &path,
            "I0926 11:59:00.0 1 file.go:1] StreamGenerateContent ResponseID: old\n",
        )
        .unwrap();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs((now() - 365 * 86400) as u64))
            .unwrap();
        assert_eq!(
            scan(&[dir.path().into()], now(), time::UtcOffset::UTC).state,
            State::NoRecentEvents
        );
        fs::write(
            &path,
            "2026-09-26T11:59:00Z StreamGenerateContent ResponseID: incomplete",
        )
        .unwrap();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(now() as u64))
            .unwrap();
        assert_eq!(
            scan(&[dir.path().into()], now(), time::UtcOffset::UTC).state,
            State::NoRecentEvents
        );
        assert!(event(
            "2026-09-26T11:59:00Z received prompt: StreamGenerateContent ResponseID: pretend",
            now(),
            time::UtcOffset::UTC
        )
        .is_none());
    }

    #[test]
    fn recognizes_license_3501_account_ineligible_dead_proxy_and_expanded_rpcs() {
        let parse = |s: &str| event(s, now(), time::UtcOffset::UTC).map(|e| e.state);

        // #3501 / SUBSCRIPTION_REQUIRED via expanded RPCs or bare subscription code.
        for line in [
            "2026-09-26T11:59:00Z [error] cloudaicompanion.googleapis.com: error #3501",
            "2026-09-26T11:59:00Z [warn] LoadCodeAssist: SUBSCRIPTION_REQUIRED",
            "2026-09-26T11:59:00Z [error] SUBSCRIPTION_REQUIRED (#3501)",
            "2026-09-26T11:59:00Z [warn] License check failed (#3501)",
        ] {
            assert_eq!(parse(line), Some(State::LicenseRequired), "{line}");
        }

        // Split: API HTTP 400 FAILED_PRECONDITION (RegionBlocked) vs AccountIneligible.
        for line in [
            "2026-09-26T11:59:00Z [error] LoadCodeAssist: HTTP 400 FAILED_PRECONDITION",
            "2026-09-26T11:59:00Z [error] cloudaicompanion: FAILED_PRECONDITION (code 400): User location is not supported",
        ] {
            assert_eq!(parse(line), Some(State::RegionBlocked), "{line}");
        }
        for line in [
            "2026-09-26T11:59:00Z [error] LoadCodeAssist: This account is not eligible for Gemini Code Assist",
            "2026-09-26T11:59:00Z [warn] GetUserInfo: user is ineligible",
            "2026-09-26T11:59:00Z [error] eligibility check failed: account is not eligible",
            "2026-09-26T11:59:00Z [error] LoadCodeAssist: FAILED_PRECONDITION: not eligible for Gemini Code Assist",
        ] {
            assert_eq!(parse(line), Some(State::AccountIneligible), "{line}");
        }

        // DeadLocalProxy on 127.0.0.1 / localhost (Unix & Windows messages).
        for line in [
            "2026-09-26T11:59:00Z [error] Post \"https://oauth2.googleapis.com/token\": proxyconnect tcp: dial tcp 127.0.0.1:53129: connect: connection refused",
            "2026-09-26T11:59:00Z [error] Post \"https://oauth2.googleapis.com/token\": proxyconnect tcp: dial tcp 127.0.0.1:53129: connectex: No connection could be made because the target machine actively refused it.",
            "2026-09-26T11:59:00Z [error] LoadCodeAssist: Post \"http://127.0.0.1:8585/v1internal:loadCodeAssist\": dial tcp 127.0.0.1:8585: connect: connection refused",
        ] {
            assert_eq!(parse(line), Some(State::DeadLocalProxy), "{line}");
        }

        // 502 / Bad Gateway & oauth2 errors classify as RequestFailed (not ignored),
        // while numeric substrings like 15020 do not falsely match 502.
        for line in [
            "2026-09-26T11:59:00Z [error] oauth2.googleapis.com: timeout",
            "2026-09-26T11:59:00Z [warn] upstream returned 502 Bad Gateway",
            "2026-09-26T11:59:00Z [error] HTTP 502",
        ] {
            assert_eq!(parse(line), Some(State::RequestFailed), "{line}");
        }
        assert_eq!(
            parse("2026-09-26T11:59:00Z [error] unrelated port 15020 failed"),
            None
        );
        assert!(State::LicenseRequired.is_account_restriction());
        assert!(State::VerificationRequired.is_account_restriction());
        assert!(State::AccountIneligible.is_account_restriction());
        assert!(!State::RegionBlocked.is_account_restriction());
        assert!(!State::DeadLocalProxy.is_account_restriction());
    }

    #[test]
    fn diagnostic_window_reaches_60_minutes_and_exthost_filters_other_extensions_with_privacy() {
        let dir = tempfile::tempdir().unwrap();
        let exthost = dir.path().join("exthost.log");
        // 35 minutes before `now()` (outside 15m live window, inside 60m diagnostic window).
        fs::write(
            &exthost,
            concat!(
                "2026-09-26 11:25:00.100 [error] [google.antigravity] LoadCodeAssist: not eligible for Gemini Code Assist user=SECRET_EMAIL@example.com\n",
                "2026-09-26 11:59:00.000 [error] [unrelated.extension] proxyconnect tcp: dial tcp 127.0.0.1:9999: connection refused SECRET_OTHER\n",
            ),
        )
        .unwrap();
        let ts_35m_ago = UNIX_EPOCH + Duration::from_secs((now() - 35 * 60) as u64);
        File::options()
            .write(true)
            .open(&exthost)
            .unwrap()
            .set_modified(ts_35m_ago)
            .unwrap();

        // Live UI 15-minute window ignores the 35-minute-old event and the unrelated extension.
        let live = scan(&[dir.path().into()], now(), time::UtcOffset::UTC);
        assert_eq!(live.state, State::NoRecentEvents);

        // Diagnostic 60-minute window captures AccountIneligible from exthost.log
        // while ignoring the unrelated extension error and leaking zero PII or paths.
        let diag = scan_within(
            &[dir.path().into()],
            now(),
            time::UtcOffset::UTC,
            DIAGNOSTIC_FRESH_SECONDS,
        );
        assert_eq!(diag.state, State::AccountIneligible);
        assert!(diag.warning());
        let json = serde_json::to_string(&diag).unwrap();
        for secret in [
            "SECRET_EMAIL",
            "SECRET_OTHER",
            "exthost",
            &dir.path().display().to_string(),
        ] {
            assert!(!json.contains(secret), "leaked {secret} in {json}");
        }

        // 90 minutes later even the 60-minute diagnostic window expires.
        let expired = scan_within(
            &[dir.path().into()],
            now() + 90 * 60,
            time::UtcOffset::UTC,
            DIAGNOSTIC_FRESH_SECONDS,
        );
        assert_eq!(expired.state, State::NoRecentEvents);
    }

    #[test]
    fn parses_antigravity_2_39_glog_prefix_without_leaking_error_token() {
        let parse = |s: &str| event(s, now(), time::UtcOffset::UTC).map(|e| e.state);

        // Antigravity 2.39.0 emits `ERROR: logging before google.Init: ` (or `flag.Parse: `)
        // before every glog line in language_server.log. The prefix must be stripped before
        // message classification so healthy lines never trip `error` -> `RequestFailed`.
        for ok_stream in [
            "ERROR: logging before google.Init: I0926 11:59:00.902456 47195 http_helpers.go:817] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse ResponseID: resp-123",
            "ERROR: logging before flag.Parse: I0926 11:59:01.123456 47195 http_helpers.go:817] StreamGenerateContent ResponseID: resp-456",
        ] {
            let (_, message) = timestamp(ok_stream, now(), time::UtcOffset::UTC).unwrap();
            assert!(!message.contains("ERROR:"), "prefix leaked into message: {message}");
            assert_eq!(parse(ok_stream), Some(State::StreamStarted), "{ok_stream}");
        }

        // Healthy RPC info lines with the glog prefix must NOT falsely classify as RequestFailed.
        for neutral in [
            "ERROR: logging before google.Init: I0926 11:59:00.100000 47195 cascade.go:42] Cascade: starting session",
            "ERROR: logging before flag.Parse: I0926 11:59:00.200000 47195 server.go:10] language server ready",
        ] {
            assert_eq!(parse(neutral), None, "{neutral}");
        }

        // Every error state with the glog prefix must still be recognized cleanly.
        assert_eq!(
            parse("ERROR: logging before google.Init: E0926 11:59:00.994766 47195 errorreport.go:307] agent executor error: generating and executing: FAILED_PRECONDITION (code 400): User location is not supported for the API use."),
            Some(State::RegionBlocked)
        );
        assert_eq!(
            parse("ERROR: logging before google.Init: E0926 11:59:00.500000 47195 cascade.go:99] Cascade: You do not have a valid license of this product (#3501)"),
            Some(State::LicenseRequired)
        );
        assert_eq!(
            parse("ERROR: logging before google.Init: E0926 11:59:00.500000 47195 client.go:50] StreamGenerateContent error: verify your account"),
            Some(State::VerificationRequired)
        );
        assert_eq!(
            parse("ERROR: logging before google.Init: E0926 11:59:00.500000 47195 client.go:50] Post \"https://oauth2.googleapis.com/token\": proxyconnect tcp: dial tcp 127.0.0.1:53129: connect: connection refused"),
            Some(State::DeadLocalProxy)
        );
        assert_eq!(
            parse("ERROR: logging before google.Init: W0926 11:59:00.500000 47195 client.go:50] StreamGenerateContent failed: quota exceeded"),
            Some(State::RateLimited)
        );
        assert_eq!(
            parse("ERROR: logging before google.Init: E0926 11:59:00.500000 47195 cascade.go:80] Cascade failed: unexpected EOF"),
            Some(State::RequestFailed)
        );

        // End-to-end file scan with Antigravity 2.39.0 prefixed language_server.log.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("language_server.log");
        fs::write(
            &path,
            concat!(
                "ERROR: logging before google.Init: I0926 11:58:00.100000 47195 cascade.go:10] Cascade: initializing\n",
                "ERROR: logging before google.Init: I0926 11:59:00.902456 47195 http_helpers.go:817] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse ResponseID: secret-resp\n",
            ),
        )
        .unwrap();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(now() as u64))
            .unwrap();
        let obs = scan(&[dir.path().into()], now(), time::UtcOffset::UTC);
        assert_eq!(obs.state, State::StreamStarted);
        assert!(obs.last_failure.is_none());
        assert_eq!(obs.files_checked, 1);
    }
}
