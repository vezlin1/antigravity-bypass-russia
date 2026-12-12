#![allow(dead_code)]

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const FORWARDER_FLAG: &str = "--dns-forwarder";
pub const TASK_NAME: &str = "AntigravityBypassRussia";
pub const LAUNCHD_LABEL: &str = "com.antigravity.bypass.russia";
pub const LAUNCHD_PLIST: &str = "/Library/LaunchDaemons/com.antigravity.bypass.russia.plist";
pub const SYSTEMD_SERVICE: &str = "/etc/systemd/system/antigravity-bypass-russia.service";
pub const SYSTEMD_LABEL: &str = "antigravity-bypass-russia";
pub const EXE_NAME: &str = if cfg!(target_os = "windows") {
    "ag_dns.exe"
} else {
    "ag_dns"
};

pub fn install_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        windows_acl::program_data_dir().join("AntigravityBypassRussia")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/AntigravityBypassRussia")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        PathBuf::from("/var/lib/antigravity_bypass_russia")
    }
}

pub fn installed_exe() -> PathBuf {
    install_dir().join(EXE_NAME)
}

const STDERR_TAIL_MAX_BYTES: u64 = 16 * 1024;

/// Read up to the last `max_lines` non-empty lines from the service stderr log
/// (`stderr.log` written by macOS LaunchDaemon, falling back to `dns_relay.log`),
/// reading at most 16 KiB from the tail of the file and refusing symlinks or
/// non-regular files.
pub fn read_stderr_tail(max_lines: usize) -> Option<String> {
    if max_lines == 0 {
        return None;
    }
    let dir = install_dir();
    read_log_tail_from_path(&dir.join("stderr.log"), max_lines, STDERR_TAIL_MAX_BYTES).or_else(
        || read_log_tail_from_path(&dir.join("dns_relay.log"), max_lines, STDERR_TAIL_MAX_BYTES),
    )
}

fn read_log_tail_from_path(path: &Path, max_lines: usize, max_bytes: u64) -> Option<String> {
    use std::io::{Seek, SeekFrom};
    if max_lines == 0 || max_bytes == 0 {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return None;
        }
    }

    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = options.open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.is_file() {
        return None;
    }
    let len = opened_meta.len();
    if len == 0 {
        return None;
    }
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    let slice = if start > 0 {
        // Drop a potentially mid-line partial prefix when seeking past byte 0.
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => &buf[..],
        }
    } else {
        &buf[..]
    };
    let text = String::from_utf8_lossy(slice);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let tail_start = lines.len().saturating_sub(max_lines);
    Some(lines[tail_start..].join("\n"))
}

#[cfg(windows)]
mod windows_acl {
    use std::ffi::{c_void, OsStr, OsString};
    use std::fs;
    use std::os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    };
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, LocalFree, ERROR_ALREADY_EXISTS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
            HANDLE, INVALID_HANDLE_VALUE,
        },
        Security::{
            GetSecurityDescriptorDacl, IsWellKnownSid, WinBuiltinAdministratorsSid,
            WinLocalSystemSid, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateDirectoryW, CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            OPEN_EXISTING,
        },
        UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath},
    };

    /// Protected DACL for `C:\ProgramData\AntigravityBypassRussia`:
    /// - `NT AUTHORITY\SYSTEM` (`SY`): Full Control (`FA`), inherited by files/subdirs (`OICI`)
    /// - `BUILTIN\Administrators` (`BA`): Full Control (`FA`), inherited by files/subdirs (`OICI`)
    /// - `BUILTIN\Users` (`BU`): Read & Execute (`0x1200a9`), inherited by files/subdirs (`OICI`)
    /// - Protected (`P`) disables inherited `CREATOR OWNER` Full Control from `ProgramData`.
    pub(super) const INSTALL_DIR_SDDL: &str =
        "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const KF_FLAG_DONT_VERIFY: u32 = 0x0000_4000;

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pointer: *const c_void);
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut PSECURITY_DESCRIPTOR,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: HANDLE,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut ACL,
            pp_sacl: *mut *mut ACL,
            pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
        ) -> u32;
        fn SetSecurityInfo(
            handle: HANDLE,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut ACL,
            p_sacl: *mut ACL,
        ) -> u32;
    }

    pub(super) struct LocalMem(pub(super) *mut c_void);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn wide_nul(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub(super) fn resolve_known_program_data() -> Result<PathBuf, String> {
        let mut raw = std::ptr::null_mut();
        let hr = unsafe {
            SHGetKnownFolderPath(
                &FOLDERID_ProgramData,
                KF_FLAG_DONT_VERIFY,
                std::ptr::null_mut(),
                &mut raw,
            )
        };
        if hr < 0 {
            return Err(format!("SHGetKnownFolderPath(ProgramData): HRESULT {hr:#x}"));
        }
        if raw.is_null() {
            return Err("SHGetKnownFolderPath(ProgramData) вернул пустой путь".into());
        }
        let mut len = 0usize;
        while unsafe { *raw.add(len) } != 0 {
            len += 1;
        }
        let path = PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(raw, len)
        }));
        unsafe {
            CoTaskMemFree(raw.cast());
        }
        if !path.is_absolute() {
            return Err("Путь ProgramData не является абсолютным".into());
        }
        Ok(path)
    }

    pub(super) fn program_data_dir() -> PathBuf {
        static PROGRAM_DATA: OnceLock<PathBuf> = OnceLock::new();
        PROGRAM_DATA
            .get_or_init(|| {
                resolve_known_program_data()
                    .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
            })
            .clone()
    }

    pub(super) fn parse_sddl_descriptor(sddl: &str) -> Result<LocalMem, String> {
        let wide = wide_nul(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
            || sd.is_null()
        {
            return Err(format!(
                "Не удалось разобрать SDDL каталога службы: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(LocalMem(sd))
    }

    pub(super) fn extract_dacl(sd: PSECURITY_DESCRIPTOR) -> Result<*mut ACL, String> {
        let mut present: i32 = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted: i32 = 0;
        if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0 {
            return Err(format!(
                "Не удалось извлечь DACL из SDDL: {}",
                std::io::Error::last_os_error()
            ));
        }
        if present == 0 || dacl.is_null() {
            return Err("В защищённом SDDL отсутствует DACL".into());
        }
        Ok(dacl)
    }

    pub(super) fn is_trusted_owner_sid(sid: *mut c_void) -> bool {
        if sid.is_null() {
            return false;
        }
        unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        }
    }

    pub(super) fn reject_reparse_point_if_exists(path: &Path) -> Result<(), String> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || meta.file_type().is_symlink()
                {
                    return Err(format!(
                        "Путь службы {} является символической ссылкой или junction (reparse point); операция отменена",
                        path.display()
                    ));
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Проверка пути службы {}: {e}", path.display())),
        }
    }

    pub(super) fn reject_reparse_point_or_non_dir(path: &Path) -> Result<bool, String> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || meta.file_type().is_symlink()
                {
                    return Err(format!(
                        "Каталог службы {} является символической ссылкой или junction (reparse point); установка отменена",
                        path.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "Путь каталога службы {} не является каталогом",
                        path.display()
                    ));
                }
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("Проверка каталога службы {}: {e}", path.display())),
        }
    }

    /// Create (with strict SDDL) or validate an existing Windows service install
    /// directory: rejects reparse points/junctions, verifies owner is
    /// `BUILTIN\Administrators` or `NT AUTHORITY\SYSTEM`, and enforces the
    /// protected DACL on the opened directory handle without TOCTOU races.
    pub(super) fn ensure_hardened_install_dir(dir: &Path) -> Result<(), String> {
        if let Some(parent) = dir.parent() {
            reject_reparse_point_if_exists(parent)?;
        }
        let existed = reject_reparse_point_or_non_dir(dir)?;
        let sd = parse_sddl_descriptor(INSTALL_DIR_SDDL)?;
        let dacl = extract_dacl(sd.0)?;

        if !existed {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: 0,
            };
            let wide = wide_nul(dir.as_os_str());
            if unsafe { CreateDirectoryW(wide.as_ptr(), &sa) } == 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error().map(|c| c as u32) {
                    Some(ERROR_ALREADY_EXISTS) => {}
                    Some(ERROR_PATH_NOT_FOUND) => {
                        if let Some(parent) = dir.parent() {
                            fs::create_dir_all(parent).map_err(|e| {
                                format!(
                                    "Не удалось создать родительский каталог службы {}: {e}",
                                    parent.display()
                                )
                            })?;
                            reject_reparse_point_if_exists(parent)?;
                        }
                        if unsafe { CreateDirectoryW(wide.as_ptr(), &sa) } == 0 {
                            let err2 = std::io::Error::last_os_error();
                            if err2.raw_os_error().map(|c| c as u32) != Some(ERROR_ALREADY_EXISTS) {
                                return Err(format!(
                                    "Не удалось создать директорию службы {}: {err2}",
                                    dir.display()
                                ));
                            }
                        }
                    }
                    _ => {
                        return Err(format!(
                            "Не удалось создать директорию службы {}: {err}",
                            dir.display()
                        ));
                    }
                }
            }
        }

        let wide = wide_nul(dir.as_os_str());
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(format!(
                "Не удалось открыть каталог службы {} для проверки прав: {}",
                dir.display(),
                std::io::Error::last_os_error()
            ));
        }
        let handle = HandleGuard(raw);

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
            return Err(format!(
                "Не удалось проверить атрибуты каталога службы {}: {}",
                dir.display(),
                std::io::Error::last_os_error()
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "Каталог службы {} является ссылкой или junction (reparse point); установка отменена",
                dir.display()
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(format!(
                "Путь каталога службы {} не является каталогом",
                dir.display()
            ));
        }

        let mut owner_sid: *mut c_void = std::ptr::null_mut();
        let mut owner_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let owner_code = unsafe {
            GetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut owner_sd,
            )
        };
        let _owner_sd_guard = LocalMem(owner_sd);
        if owner_code != ERROR_SUCCESS {
            return Err(format!(
                "Не удалось проверить владельца каталога службы {}: код {owner_code}",
                dir.display()
            ));
        }
        if !is_trusted_owner_sid(owner_sid) {
            return Err(format!(
                "Каталог службы {} принадлежит не Администраторам/SYSTEM (возможна подмена). Удалите каталог вручную от имени администратора и повторите настройку.",
                dir.display()
            ));
        }

        let acl_code = unsafe {
            SetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        if acl_code != ERROR_SUCCESS {
            return Err(format!(
                "Не удалось применить защищённый ACL на каталог службы {}: код {acl_code}",
                dir.display()
            ));
        }

        Ok(())
    }
}

#[cfg(any(target_os = "macos", test))]
fn classify_launchd_query(success: bool, code: Option<i32>, stderr: &str) -> Result<bool, String> {
    if success {
        return Ok(true);
    }
    if code == Some(113) || stderr.contains("Could not find service") {
        return Ok(false);
    }
    Err(format!(
        "Проверка launchd (код {code:?}): {}",
        stderr.trim()
    ))
}

#[cfg(target_os = "macos")]
fn mac_job_loaded() -> Result<bool, String> {
    let output =
        crate::system::command::output("launchctl", ["print", &format!("system/{LAUNCHD_LABEL}")])
            .map_err(|e| format!("launchctl print: {e}"))?;
    classify_launchd_query(
        output.status.success(),
        output.status.code(),
        &String::from_utf8_lossy(&output.stderr),
    )
}

/// How long `unload_mac_job` waits for launchd to drop the job after `bootout`.
#[cfg(any(target_os = "macos", test))]
const LAUNCHD_UNLOAD_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);
#[cfg(any(target_os = "macos", test))]
const LAUNCHD_UNLOAD_POLL: std::time::Duration = std::time::Duration::from_millis(250);

/// `launchctl bootout` can return while launchd is still tearing the job down
/// (the daemon is handling SIGTERM), so `launchctl print` briefly still finds
/// it (#154). Polls until the job is gone (`Ok(true)`) or the budget is spent
/// (`Ok(false)`); a failed query stops the wait.
#[cfg(any(target_os = "macos", test))]
fn wait_for_launchd_unload<Q, S>(
    mut loaded: Q,
    mut sleep: S,
    budget: std::time::Duration,
    poll: std::time::Duration,
) -> Result<bool, String>
where
    Q: FnMut() -> Result<bool, String>,
    S: FnMut(std::time::Duration),
{
    let mut waited = std::time::Duration::ZERO;
    loop {
        if !loaded()? {
            return Ok(true);
        }
        if waited >= budget {
            return Ok(false);
        }
        sleep(poll);
        waited += poll;
    }
}

#[cfg(target_os = "macos")]
fn unload_mac_job() -> Result<(), String> {
    if !mac_job_loaded()? {
        return Ok(());
    }
    let output = crate::system::command::output(
        "launchctl",
        ["bootout", &format!("system/{LAUNCHD_LABEL}")],
    )
    .map_err(|e| format!("launchctl bootout: {e}"))?;
    if wait_for_launchd_unload(
        mac_job_loaded,
        std::thread::sleep,
        LAUNCHD_UNLOAD_BUDGET,
        LAUNCHD_UNLOAD_POLL,
    )? {
        return Ok(());
    }
    if !output.status.success() {
        return Err(format!(
            "Не выгрузить DNS-службу: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Err("DNS-служба ещё зарегистрирована в launchd; повторите отключение".into())
}

#[cfg(test)]
mod launchd_tests {
    use super::*;

    #[test]
    fn absent_job_is_idempotent_but_query_failure_blocks_cleanup() {
        assert_eq!(
            super::classify_launchd_query(false, Some(113), "Could not find service").unwrap(),
            false
        );
        assert_eq!(
            super::classify_launchd_query(true, Some(0), "").unwrap(),
            true
        );
        assert!(super::classify_launchd_query(false, Some(1), "Operation not permitted").is_err());
        assert!(super::classify_launchd_query(false, None, "").is_err());
    }

    #[test]
    fn unload_waits_for_launchd_to_drop_the_job_within_a_budget() {
        use std::time::Duration;
        let budget = Duration::from_secs(1);
        let poll = Duration::from_millis(250);

        // Still listed right after bootout, gone on the third query (#154).
        let mut queries = 0;
        let mut slept = Duration::ZERO;
        let unloaded = wait_for_launchd_unload(
            || {
                queries += 1;
                Ok(queries < 3)
            },
            |d| slept += d,
            budget,
            poll,
        )
        .unwrap();
        assert!(unloaded);
        assert_eq!(queries, 3);
        assert_eq!(slept, poll * 2);

        // Never drops: give up after the budget, without sleeping past it.
        let mut queries = 0;
        let mut slept = Duration::ZERO;
        let unloaded = wait_for_launchd_unload(
            || {
                queries += 1;
                Ok(true)
            },
            |d| slept += d,
            budget,
            poll,
        )
        .unwrap();
        assert!(!unloaded);
        assert_eq!(slept, budget);
        assert_eq!(queries, 5);

        // A failed launchd query is not a reason to keep waiting.
        let mut slept = Duration::ZERO;
        let error = wait_for_launchd_unload(
            || Err("Проверка launchd (код Some(1)): denied".to_string()),
            |d| slept += d,
            budget,
            poll,
        )
        .unwrap_err();
        assert!(error.contains("denied"));
        assert_eq!(slept, Duration::ZERO);

        assert!(LAUNCHD_UNLOAD_BUDGET >= Duration::from_secs(10));
        assert!(LAUNCHD_UNLOAD_POLL < LAUNCHD_UNLOAD_BUDGET);
    }

    #[test]
    fn kickstart_failures_name_the_load_step() {
        let mut logs: Vec<String> = Vec::new();
        load_mac_job_with(
            |args| match args[0] {
                "kickstart" => Err("timed out".to_string()),
                _ => Ok(LaunchctlOutcome {
                    success: true,
                    stderr: String::new(),
                }),
            },
            |msg| logs.push(msg.to_string()),
        )
        .unwrap();
        assert_eq!(logs.len(), 1, "{logs:?}");
        assert!(logs[0].contains("(после bootstrap): timed out"), "{logs:?}");

        let mut logs: Vec<String> = Vec::new();
        load_mac_job_with(
            |args| match args[0] {
                "bootstrap" => Ok(LaunchctlOutcome {
                    success: false,
                    stderr: "Bootstrap failed: 5".into(),
                }),
                "kickstart" => Err("timed out".to_string()),
                _ => Ok(LaunchctlOutcome {
                    success: true,
                    stderr: String::new(),
                }),
            },
            |msg| logs.push(msg.to_string()),
        )
        .unwrap();
        assert!(
            logs.iter().any(|l| l.contains("(после load -w): timed out")),
            "{logs:?}"
        );
    }

    #[test]
    fn macos_plist_uses_standard_priority_and_short_throttle_interval() {
        let plist = macos_launchd_plist(
            Path::new("/Library/Application Support/AntigravityBypassRussia/ag_dns"),
            Path::new("/Library/Application Support/AntigravityBypassRussia"),
        );
        assert!(plist.contains("<key>ProcessType</key>\n    <string>Standard</string>"));
        assert!(plist.contains("<key>Nice</key>\n    <integer>0</integer>"));
        assert!(plist.contains("<key>ThrottleInterval</key>\n    <integer>2</integer>"));
        assert!(!plist.contains("LowPriorityIO"));
        assert!(!plist.contains("<string>Background</string>"));
        assert!(!plist.contains("<integer>10</integer>"));
        assert!(!plist.contains("<integer>30</integer>"));
    }

    #[test]
    fn load_mac_job_runs_enable_bootstrap_and_kickstart_in_order() {
        let mut calls: Vec<Vec<String>> = Vec::new();
        let mut logs: Vec<String> = Vec::new();
        let target = format!("system/{LAUNCHD_LABEL}");
        load_mac_job_with(
            |args| {
                calls.push(args.iter().map(|s| (*s).to_string()).collect());
                Ok(LaunchctlOutcome {
                    success: true,
                    stderr: String::new(),
                })
            },
            |msg| logs.push(msg.to_string()),
        )
        .unwrap();
        assert_eq!(
            calls,
            vec![
                vec!["enable".to_string(), target.clone()],
                vec![
                    "bootstrap".to_string(),
                    "system".to_string(),
                    LAUNCHD_PLIST.to_string()
                ],
                vec!["kickstart".to_string(), "-k".to_string(), target],
            ]
        );
        assert!(logs.is_empty());
    }

    #[test]
    fn load_mac_job_falls_back_to_load_w_and_reports_stderr_on_failure() {
        let mut calls: Vec<Vec<String>> = Vec::new();
        let mut logs: Vec<String> = Vec::new();
        load_mac_job_with(
            |args| {
                calls.push(args.iter().map(|s| (*s).to_string()).collect());
                let success = args[0] != "bootstrap";
                Ok(LaunchctlOutcome {
                    success,
                    stderr: if success {
                        String::new()
                    } else {
                        "Bootstrap failed: 5: Input/output error".into()
                    },
                })
            },
            |msg| logs.push(msg.to_string()),
        )
        .unwrap();
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0][0], "enable");
        assert_eq!(calls[1][0], "bootstrap");
        assert_eq!(calls[2], vec!["load", "-w", LAUNCHD_PLIST]);
        assert_eq!(calls[3][0], "kickstart");
        assert!(logs.iter().any(|l| l.contains("Bootstrap failed: 5")));

        let err = load_mac_job_with(
            |args| {
                Ok(LaunchctlOutcome {
                    success: false,
                    stderr: format!("{} error", args[0]),
                })
            },
            |_| {},
        )
        .unwrap_err();
        assert!(err.contains("bootstrap: bootstrap error"), "{err}");
        assert!(err.contains("load -w: load error"), "{err}");
    }

    #[test]
    fn read_stderr_tail_bounds_bytes_and_extracts_last_non_empty_lines() {
        let temp = tempfile::tempdir().unwrap();
        let log = temp.path().join("stderr.log");
        assert_eq!(read_log_tail_from_path(&log, 10, 1024), None);

        fs::write(&log, b"   \n\n  \r\n").unwrap();
        assert_eq!(read_log_tail_from_path(&log, 10, 1024), None);
        assert_eq!(read_log_tail_from_path(&log, 0, 1024), None);

        fs::write(
            &log,
            b"line 1\n\nline 2\nline 3\n  line 4  \nline 5\n",
        )
        .unwrap();
        assert_eq!(
            read_log_tail_from_path(&log, 3, 1024).as_deref(),
            Some("line 3\nline 4\nline 5")
        );

        // Large file exceeding byte budget must drop the partial first line cleanly.
        let mut big = String::new();
        for i in 0..200 {
            big.push_str(&format!("entry-{i:04}: padding-payload-0123456789\n"));
        }
        fs::write(&log, big.as_bytes()).unwrap();
        let tail = read_log_tail_from_path(&log, 2, 120).unwrap();
        assert_eq!(
            tail,
            "entry-0198: padding-payload-0123456789\nentry-0199: padding-payload-0123456789"
        );

        // Refuses non-regular files (directories).
        assert_eq!(read_log_tail_from_path(temp.path(), 5, 1024), None);
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn task_xml_preserves_spaces_unicode_ampersands_and_quotes_in_paths() {
        let path = Path::new(r"D:\Данные & John's Apps\ag_dns.exe");
        let xml = windows_task_xml(path).replace('\'', "''");
        let script = format!("[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); $ErrorActionPreference='Stop'; $task=[xml]'{xml}'; ConvertTo-Json -Compress -InputObject ([string]$task.Task.Actions.Exec.Command)");
        let out = crate::system::powershell::output(&script).unwrap();
        assert!(out.status.success(), "{out:?}");
        let command: String = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(command, format!("\"{}\"", path.display()));
    }

    #[test]
    fn maintenance_marker_holds_back_the_watchdog_only_while_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("maintenance");
        assert!(!marker_fresh(&marker, std::time::Duration::from_secs(120)));
        fs::write(&marker, b"setup").unwrap();
        assert!(marker_fresh(&marker, std::time::Duration::from_secs(120)));
        // A setup that crashed leaves an old marker: the watchdog resumes.
        assert!(!marker_fresh(&marker, std::time::Duration::ZERO));
    }

    #[test]
    fn task_xml_restarts_the_service_and_watches_it_every_five_minutes() {
        let xml = windows_task_xml(Path::new(r"C:\ProgramData\x\ag_dns.exe"));
        assert!(xml.contains("<Priority>5</Priority>"));
        assert!(xml.contains("<Count>999</Count>"));
        assert!(xml.contains("<Interval>PT5M</Interval>"));
        assert!(xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
    }

    #[test]
    fn task_query_distinguishes_absence_from_scheduler_failure() {
        use std::os::windows::process::ExitStatusExt;
        for (text, code, expected) in [
            ("", 0, Some(false)),
            (
                "\"\\other\\AntigravityBypassRussia\",\"N/A\",\"Ready\"",
                0,
                Some(false),
            ),
            (
                "\"\\AntigravityBypassRussia,other\",\"N/A\",\"Ready\"",
                0,
                Some(false),
            ),
            (
                "\"\\AntigravityBypassRussia\",\"Н/Д\",\"Выполняется\"",
                0,
                Some(true),
            ),
            (
                "\"\\ANTIGRAVITYBYPASSRUSSIA\",\"N/A\",\"Ready\"",
                0,
                Some(true),
            ),
            ("\"\\AntigravityBypassRussia\",\"N/A\",\"Ready\"", 1, None),
        ] {
            let result = registered_response(std::process::Output {
                status: std::process::ExitStatus::from_raw(code),
                stdout: text.as_bytes().to_vec(),
                stderr: b"scheduler query failed".to_vec(),
            });
            match expected {
                Some(value) => assert_eq!(result.unwrap(), value),
                None => assert!(result.unwrap_err().contains("scheduler query failed")),
            }
        }
    }

    #[test]
    fn program_data_resolves_via_known_folder_and_install_dir_uses_it() {
        let pd = windows_acl::resolve_known_program_data().unwrap();
        assert!(pd.is_absolute(), "ProgramData must be absolute: {pd:?}");
        assert!(pd.is_dir(), "ProgramData must exist: {pd:?}");
        assert_eq!(install_dir(), pd.join("AntigravityBypassRussia"));
    }

    #[test]
    fn install_dir_sddl_parses_into_valid_protected_dacl() {
        let sd = windows_acl::parse_sddl_descriptor(windows_acl::INSTALL_DIR_SDDL).unwrap();
        assert!(!sd.0.is_null());
        let dacl = windows_acl::extract_dacl(sd.0).unwrap();
        assert!(!dacl.is_null());
    }

    #[test]
    fn trusted_owner_sid_accepts_only_system_and_administrators() {
        use windows_sys::Win32::Security::{
            CreateWellKnownSid, WinBuiltinAdministratorsSid, WinBuiltinUsersSid,
            WinLocalSystemSid, WinWorldSid,
        };
        assert!(!windows_acl::is_trusted_owner_sid(std::ptr::null_mut()));
        for (sid_type, expected) in [
            (WinLocalSystemSid, true),
            (WinBuiltinAdministratorsSid, true),
            (WinBuiltinUsersSid, false),
            (WinWorldSid, false),
        ] {
            let mut buf = [0u8; 68];
            let mut size = buf.len() as u32;
            assert_ne!(
                unsafe {
                    CreateWellKnownSid(
                        sid_type,
                        std::ptr::null_mut(),
                        buf.as_mut_ptr().cast(),
                        &mut size,
                    )
                },
                0
            );
            assert_eq!(
                windows_acl::is_trusted_owner_sid(buf.as_mut_ptr().cast()),
                expected
            );
        }
    }

    #[test]
    fn windows_install_dir_hardening_rejects_files_and_ntfs_junctions() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("real-target");
        fs::create_dir(&target).unwrap();
        assert!(windows_acl::reject_reparse_point_or_non_dir(&target).unwrap());
        assert!(!windows_acl::reject_reparse_point_or_non_dir(&temp.path().join("absent")).unwrap());

        let regular_file = temp.path().join("not-a-dir");
        fs::write(&regular_file, b"x").unwrap();
        assert!(windows_acl::reject_reparse_point_or_non_dir(&regular_file).is_err());

        // mklink /J creates an NTFS junction without requiring elevation.
        let junction = temp.path().join("junction-dir");
        let cmd_exe = std::env::var_os("ComSpec").unwrap_or_else(|| "cmd.exe".into());
        let out = std::process::Command::new(cmd_exe)
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(out.status.success(), "mklink /J failed: {out:?}");

        let err = windows_acl::reject_reparse_point_or_non_dir(&junction).unwrap_err();
        assert!(err.contains("reparse point") || err.contains("junction"), "{err}");
        let err2 = windows_acl::ensure_hardened_install_dir(&junction).unwrap_err();
        assert!(
            err2.contains("reparse point") || err2.contains("junction"),
            "{err2}"
        );
        // Clean up junction cleanly before tempdir drops.
        let _ = fs::remove_dir(&junction);
    }
}

fn same_file_bytes(a: &Path, b: &Path) -> bool {
    let (Ok(meta_a), Ok(meta_b)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    if meta_a.len() != meta_b.len() {
        return false;
    }
    let (Ok(mut fa), Ok(mut fb)) = (File::open(a), File::open(b)) else {
        return false;
    };
    let mut buf_a = [0u8; 64 * 1024];
    let mut buf_b = [0u8; 64 * 1024];
    loop {
        let (Ok(n_a), Ok(n_b)) = (fa.read(&mut buf_a), fb.read(&mut buf_b)) else {
            return false;
        };
        if n_a != n_b || buf_a[..n_a] != buf_b[..n_b] {
            return false;
        }
        if n_a == 0 {
            return true;
        }
    }
}

pub fn installed_matches_current() -> Option<bool> {
    let installed = installed_exe();
    let current = std::env::current_exe().ok()?;
    if !installed.is_file() || !current.is_file() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        installed_from_source(&installed, &current)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Some(same_file_bytes(&installed, &current))
    }
}

/// macOS re-signs the installed service copy (ad-hoc `codesign`), so its bytes
/// never equal the running executable. Record which source produced the
/// installed bytes instead of comparing the two files.
#[cfg(any(target_os = "macos", test))]
fn source_record_path(installed: &Path) -> PathBuf {
    installed.with_file_name("service-source.sha256")
}

#[cfg(any(target_os = "macos", test))]
fn file_sha256(path: &Path) -> std::io::Result<String> {
    fs::read(path).map(|bytes| super::journal::digest(&bytes))
}

#[cfg(any(target_os = "macos", test))]
fn record_installed_source(installed: &Path, source: &Path) -> Result<(), String> {
    let line = format!(
        "{} {}\n",
        file_sha256(source).map_err(|e| e.to_string())?,
        file_sha256(installed).map_err(|e| e.to_string())?
    );
    super::fs_utils::robust_write_file(&source_record_path(installed), line.as_bytes())
}

/// `Some(true)` when the installed copy was produced from `source`. `None`
/// when that is unknown: no record yet (installed by an older version) or the
/// installed bytes changed since (e.g. a previous binary was restored).
#[cfg(any(target_os = "macos", test))]
fn installed_from_source(installed: &Path, source: &Path) -> Option<bool> {
    let record = fs::read_to_string(source_record_path(installed)).ok()?;
    let mut fields = record.split_whitespace();
    let (recorded_source, recorded_installed) = (fields.next()?, fields.next()?);
    if file_sha256(installed).ok()? != recorded_installed {
        return None;
    }
    Some(file_sha256(source).ok()? == recorded_source)
}

fn xml_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(windows)]
fn registered_response(output: std::process::Output) -> Result<bool, String> {
    if !output.status.success() {
        return Err(format!(
            "Не удалось проверить задачу DNS-службы: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    // /FO CSV /NH always puts the full task path in the first quoted field.
    // Match the complete root task, including its closing quote and delimiter;
    // localized status/date fields and similarly named tasks are irrelevant.
    let prefix = format!("\"\\{TASK_NAME}\",");
    Ok(String::from_utf8_lossy(&output.stdout).lines().any(|line| {
        line.trim_start()
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    }))
}

/// Task Scheduler keeps every registered root task under TaskCache\Tree with
/// its GUID in "Id"; a folder of the same name has no "Id". Reading it avoids
/// listing every task on the system with `schtasks /Query`.
#[cfg(windows)]
fn registered_in_task_cache() -> Option<bool> {
    root_task_in_cache(TASK_NAME)
}

#[cfg(windows)]
fn root_task_in_cache(name: &str) -> Option<bool> {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_ANY, RRF_SUBKEY_WOW6464KEY,
    };
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let key = wide(&format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\{name}"
    ));
    let value = wide("Id");
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_ANY | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    match code {
        0 => Some(true),
        ERROR_FILE_NOT_FOUND => Some(false),
        // Access denied or an unexpected state: ask the scheduler itself.
        _ => None,
    }
}

pub fn registered_state() -> Result<bool, String> {
    #[cfg(windows)]
    {
        if let Some(registered) = registered_in_task_cache() {
            return Ok(registered);
        }
        registered_response(
            crate::system::command::output("schtasks", ["/Query", "/FO", "CSV", "/NH"])
                .map_err(|e| format!("Проверка задачи DNS-службы: {e}"))?,
        )
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new(LAUNCHD_PLIST).exists() {
            Ok(true)
        } else {
            mac_job_loaded()
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Ok(linux_has_systemd() && Path::new(SYSTEMD_SERVICE).exists())
    }
}

pub fn running_state() -> Result<bool, String> {
    #[cfg(windows)]
    {
        crate::system::process::image_running_at(EXE_NAME, &installed_exe())
            .map_err(|e| format!("Проверка процесса DNS-службы: {e}"))
    }
    #[cfg(target_os = "linux")]
    return linux_worker_pids().map(|pids| !pids.is_empty());
    #[cfg(target_os = "macos")]
    {
        #[cfg(target_os = "macos")]
        let args = vec!["-f".to_string(), format!("{} {}", EXE_NAME, FORWARDER_FLAG)];
        #[cfg(not(target_os = "macos"))]
        let args = vec![EXE_NAME.to_string()];
        let out = crate::system::command::output("pgrep", &args)
            .map_err(|e| format!("Проверка процесса DNS-службы: {e}"))?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(format!(
                "Не удалось проверить процесс DNS-службы: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_worker_pids() -> Result<Vec<i32>, String> {
    let mut pids = Vec::new();
    for entry in fs::read_dir("/proc").map_err(|e| e.to_string())?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        if stat
            .rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('Z'))
        {
            continue;
        }
        let executable = fs::read_link(entry.path().join("exe"));
        if executable
            .as_ref()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
            && stat.contains(&format!("({EXE_NAME}) "))
        {
            return Err("Не удалось проверить процесс DNS-службы; запустите проверку с правами администратора".into());
        }
        if executable.is_ok_and(|path| {
            path == installed_exe()
                || path.to_string_lossy() == format!("{} (deleted)", installed_exe().display())
        }) {
            pids.push(pid);
        }
    }
    Ok(pids)
}

fn stop_worker() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let pids = linux_worker_pids()?;
        for pid in &pids {
            if unsafe { libc::kill(*pid, libc::SIGTERM) } != 0
                && std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while !linux_worker_pids()?.is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        for pid in linux_worker_pids()?.iter().filter(|pid| pids.contains(pid)) {
            if unsafe { libc::kill(*pid, libc::SIGKILL) } != 0
                && std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
    }
    // The relay's route helpers run as child processes; stop them with it.
    #[cfg(windows)]
    crate::system::process::terminate_image_tree(
        EXE_NAME,
        Some(&installed_exe()),
        std::time::Duration::from_secs(2),
    )?;
    #[cfg(target_os = "macos")]
    crate::system::process::stop_process_by_name(EXE_NAME);
    Ok(())
}

#[cfg(any(windows, test))]
fn windows_task_xml(dst: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Antigravity Bypass Russia DNS Forwarder (Local Relay)</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>PT5M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2024-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"{}"</Command>
      <Arguments>{}</Arguments>
    </Exec>
  </Actions>
</Task>"#,
        xml_text(&dst.to_string_lossy()),
        FORWARDER_FLAG
    )
}

fn should_refresh_registration(
    reuse_registration: bool,
    binary_up_to_date: bool,
    registration_current: bool,
) -> bool {
    !reuse_registration || !binary_up_to_date || !registration_current
}

#[cfg(any(windows, test))]
fn decode_task_xml_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units).ok();
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units).ok();
    }
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if body.len() >= 4 && body.len().is_multiple_of(2) && body[1] == 0 && body[3] == 0 {
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units).ok();
    }
    String::from_utf8(body.to_vec()).ok()
}

#[cfg(any(windows, test))]
fn windows_task_xml_is_current(existing_xml: Option<&str>, dst: &Path) -> bool {
    let Some(xml) = existing_xml else {
        return false;
    };
    let lower = xml.to_ascii_lowercase();
    let expected_path = xml_text(&dst.to_string_lossy()).to_ascii_lowercase();
    lower.contains(&expected_path)
        && lower.contains(&format!("<arguments>{}</arguments>", FORWARDER_FLAG.to_ascii_lowercase()))
        && lower.contains("<interval>pt5m</interval>")
        && lower.contains("<priority>5</priority>")
        && lower.contains("<restartonfailure>")
        && lower.contains("<multipleinstancespolicy>ignorenew</multipleinstancespolicy>")
}

#[cfg(windows)]
fn query_windows_task_xml_raw() -> Option<Vec<u8>> {
    let out = crate::system::command::output("schtasks", ["/Query", "/TN", TASK_NAME, "/XML"]).ok()?;
    (out.status.success() && !out.stdout.is_empty()).then_some(out.stdout)
}

#[cfg(windows)]
fn encode_utf16le_bom(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + text.len() * 2);
    out.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

#[cfg(windows)]
fn import_windows_task_xml_bytes(dir: &Path, raw_bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut temp = tempfile::Builder::new()
        .prefix("task-")
        .suffix(".xml")
        .tempfile_in(dir)
        .map_err(|e| format!("Не удалось создать XML задачи: {e}"))?;
    temp.write_all(raw_bytes).map_err(|e| e.to_string())?;
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    let temp_path = temp.into_temp_path();

    // /Create /F updates an existing task; keep it registered if validation fails.
    let out = crate::system::command::output(
        "schtasks",
        [
            "/Create",
            "/TN",
            TASK_NAME,
            "/XML",
            &temp_path.to_string_lossy(),
            "/F",
        ],
    )
    .map_err(|e| format!("Не удалось запустить schtasks /Create: {e}"))?;
    drop(temp_path);

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("schtasks /Create завершился ошибкой: {err}"));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn macos_launchd_plist(dst: &Path, dir: &Path) -> String {
    let stderr_log = dir.join("stderr.log");
    let stdout_log = dir.join("stdout.log");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>{}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
        <key>Crashed</key>
        <true/>
    </dict>
    <key>ProcessType</key>
    <string>Standard</string>
    <key>Nice</key>
    <integer>0</integer>
    <key>ThrottleInterval</key>
    <integer>2</integer>
    <key>StandardErrorPath</key>
    <string>{}</string>
    <key>StandardOutPath</key>
    <string>{}</string>
</dict>
</plist>"#,
        LAUNCHD_LABEL,
        xml_text(&dst.to_string_lossy()),
        FORWARDER_FLAG,
        xml_text(&stderr_log.to_string_lossy()),
        xml_text(&stdout_log.to_string_lossy())
    )
}

#[cfg(target_os = "macos")]
fn write_macos_plist(content: &[u8]) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    crate::system::fs_utils::robust_write_file(Path::new(LAUNCHD_PLIST), content)
        .map_err(|e| format!("Не удалось записать plist демона: {e}"))?;
    fs::set_permissions(LAUNCHD_PLIST, fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    let file = File::open(LAUNCHD_PLIST).map_err(|e| e.to_string())?;
    if unsafe { libc::fchown(file.as_raw_fd(), 0, 0) } != 0 {
        return Err(format!(
            "Владелец plist: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn linux_systemd_unit(dst: &Path) -> String {
    format!(
        "[Unit]\n\
        Description=Antigravity Bypass Russia DNS Forwarder\n\
        After=network.target\n\n\
        [Service]\n\
        Type=simple\n\
        ExecStart={} {}\n\
        ExecStartPost={} --linux-dns-apply\n\
        Restart=on-failure\n\
        RestartSec=5\n\n\
        [Install]\n\
        WantedBy=multi-user.target\n",
        dst.display(),
        FORWARDER_FLAG,
        dst.display()
    )
}

// Prepare the complete replacement beside the destination before stopping the
// service. Closing the temporary file also permits Windows to rename it later.
fn prepare_service_binary(src: &Path, dst: &Path) -> Result<tempfile::TempPath, String> {
    let prepare = || -> std::io::Result<tempfile::TempPath> {
        let mut source = File::open(src)?;
        let parent = dst.parent().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "Нет каталога службы")
        })?;
        let mut staged = tempfile::Builder::new()
            .prefix("ag_dns-update-")
            .tempfile_in(parent)?;
        std::io::copy(&mut source, staged.as_file_mut())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            staged
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        staged.as_file().sync_all()?;
        Ok(staged.into_temp_path())
    };
    prepare().map_err(|e| format!("Не удалось подготовить обновление DNS-службы: {e}"))
}

fn finish_prepared_service_binary(staged: &Path) -> Result<(), String> {
    crate::system::fs_utils::post_write_hook(staged)?;
    // FlushFileBuffers on Windows requires a writable handle.
    File::options()
        .write(true)
        .open(staged)
        .and_then(|file| file.sync_all())
        .map_err(|e| format!("Не удалось сохранить обновление DNS-службы: {e}"))
}

#[cfg(test)]
mod binary_update_tests {
    use super::*;

    #[test]
    fn re_signed_service_copy_is_matched_by_its_recorded_source() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("antigravity-bypass-macos");
        let installed = temp.path().join(EXE_NAME);
        fs::write(&source, b"engine v1").unwrap();
        // codesign changes the bytes of the installed copy.
        fs::write(&installed, b"engine v1 + ad-hoc signature").unwrap();
        assert_eq!(
            installed_from_source(&installed, &source),
            None,
            "no record yet"
        );

        record_installed_source(&installed, &source).unwrap();
        assert_eq!(installed_from_source(&installed, &source), Some(true));

        fs::write(&source, b"engine v2").unwrap();
        assert_eq!(installed_from_source(&installed, &source), Some(false));

        // A restored older service binary invalidates the record.
        fs::write(&installed, b"engine v0 + signature").unwrap();
        assert_eq!(installed_from_source(&installed, &source), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn staged_service_signature_remains_valid_after_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let dst = temp.path().join(EXE_NAME);
        let staged = prepare_service_binary(&std::env::current_exe().unwrap(), &dst).unwrap();
        finish_prepared_service_binary(&staged).unwrap();
        fs::rename(&staged, &dst).unwrap();
        let verified = crate::system::command::output(
            "codesign",
            [
                std::ffi::OsStr::new("--verify"),
                std::ffi::OsStr::new("--strict"),
                dst.as_os_str(),
            ],
        )
        .unwrap();
        assert!(verified.status.success(), "{verified:?}");
    }

    #[test]
    fn failed_preparation_preserves_installed_binary_and_leaves_no_partial_copy() {
        let temp = tempfile::tempdir().unwrap();
        let dst = temp.path().join(EXE_NAME);
        fs::write(&dst, b"old service").unwrap();
        assert!(prepare_service_binary(&temp.path().join("missing"), &dst).is_err());
        // A directory can open on Unix but cannot be copied as a file.
        assert!(prepare_service_binary(temp.path(), &dst).is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"old service");
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[test]
    fn replacement_is_staged_beside_destination_and_preserves_source() {
        let temp = tempfile::tempdir().unwrap();
        let src = temp.path().join("new binary");
        let dst = temp.path().join(EXE_NAME);
        fs::write(&src, b"new service").unwrap();
        fs::write(&dst, b"old service").unwrap();
        let staged = prepare_service_binary(&src, &dst).unwrap();
        #[cfg(windows)]
        finish_prepared_service_binary(&staged).unwrap();
        assert_eq!(staged.parent(), dst.parent());
        assert_eq!(fs::read(&dst).unwrap(), b"old service");
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let locked = fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&dst)
                .unwrap();
            assert!(fs::rename(&staged, &dst).is_err());
            assert_eq!(fs::read(&dst).unwrap(), b"old service");
            assert_eq!(fs::read(&staged).unwrap(), b"new service");
            drop(locked);
        }
        fs::rename(&staged, &dst).unwrap();
        drop(staged);
        assert_eq!(fs::read(&dst).unwrap(), b"new service");
        assert_eq!(fs::read(&src).unwrap(), b"new service");
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
    }
}

/// Preserve an installed relay across a failed replacement, including its
/// service registration definition (Windows Task XML / macOS plist / systemd unit).
pub struct RelayBackup {
    pub registered: bool,
    running: bool,
    binary: Option<Vec<u8>>,
    #[cfg(windows)]
    task_xml: Option<Vec<u8>>,
    #[cfg(target_os = "macos")]
    plist: Option<Vec<u8>>,
    #[cfg(target_os = "macos")]
    source_record: Option<Vec<u8>>,
    #[cfg(all(unix, not(target_os = "macos")))]
    unit: Option<Vec<u8>>,
}

impl RelayBackup {
    pub fn capture() -> Result<Self, String> {
        let registered = registered_state()?;
        let running = running_state()?;
        let binary = match fs::read(installed_exe()) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !running => None,
            Err(error) => return Err(format!("Не удалось сохранить бинарник DNS-службы: {error}")),
        };
        #[cfg(windows)]
        let task_xml = if registered {
            query_windows_task_xml_raw()
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        let plist = if registered {
            match fs::read(LAUNCHD_PLIST) {
                Ok(bytes) => Some(bytes),
                Err(_) => return Err("Не найден plist работающей DNS-службы".into()),
            }
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        let source_record = fs::read(source_record_path(&installed_exe())).ok();
        #[cfg(all(unix, not(target_os = "macos")))]
        let unit = if registered {
            fs::read(SYSTEMD_SERVICE).ok()
        } else {
            None
        };
        Ok(Self {
            registered,
            running,
            binary,
            #[cfg(windows)]
            task_xml,
            #[cfg(target_os = "macos")]
            plist,
            #[cfg(target_os = "macos")]
            source_record,
            #[cfg(all(unix, not(target_os = "macos")))]
            unit,
        })
    }

    pub fn stop_replacement(&self) -> Result<(), String> {
        if !self.registered {
            return disable();
        }
        #[cfg(windows)]
        return stop_windows_worker();
        #[cfg(target_os = "macos")]
        return unload_mac_job();
        #[cfg(target_os = "linux")]
        return linux_systemctl(&["stop", SYSTEMD_LABEL]);
    }

    pub fn restore(self) -> Result<(), String> {
        restore_relay_binary(&installed_exe(), self.binary.as_deref())?;
        #[cfg(windows)]
        if self.registered {
            if let Some(xml) = self.task_xml.as_deref() {
                let dir = install_dir();
                windows_acl::ensure_hardened_install_dir(&dir)?;
                import_windows_task_xml_bytes(&dir, xml)?;
            }
        }
        #[cfg(target_os = "macos")]
        {
            let record_path = source_record_path(&installed_exe());
            match self.source_record.as_deref() {
                Some(bytes) => {
                    let _ = crate::system::fs_utils::robust_write_file(&record_path, bytes);
                }
                None => {
                    let _ = fs::remove_file(&record_path);
                }
            }
            if self.registered {
                if let Some(plist) = self.plist.as_deref() {
                    write_macos_plist(plist)?;
                }
            }
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        if self.registered && linux_has_systemd() {
            if let Some(unit) = self.unit.as_deref() {
                crate::system::fs_utils::robust_write_file(Path::new(SYSTEMD_SERVICE), unit)
                    .map_err(|e| e.to_string())?;
                linux_systemctl(&["daemon-reload"])?;
            }
        }
        if self.running {
            #[cfg(target_os = "macos")]
            load_mac_job()?;
            #[cfg(not(target_os = "macos"))]
            start()?;
            if !crate::net::wait_for_ready(
                std::time::Duration::from_secs(4),
                crate::net::relay_ready,
            ) {
                return Err("Прежняя DNS-служба не подтвердила готовность после запуска".into());
            }
        }
        Ok(())
    }
}

fn restore_relay_binary(dst: &Path, original: Option<&[u8]>) -> Result<(), String> {
    match original {
        Some(bytes) if fs::read(dst).ok().as_deref() != Some(bytes) => {
            let staged = crate::system::fs_utils::prepared_file(dst, bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                staged
                    .as_file()
                    .set_permissions(fs::Permissions::from_mode(0o755))
                    .map_err(|e| e.to_string())?;
            }
            staged
                .persist(dst)
                .map_err(|e| format!("Не удалось вернуть бинарник DNS-службы: {e}"))?;
        }
        None => match fs::remove_file(dst) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "Не удалось убрать новый бинарник DNS-службы: {error}"
                ))
            }
        },
        _ => {}
    }
    Ok(())
}

#[test]
fn relay_binary_backup_can_restore_or_remove_the_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let installed = dir.path().join(EXE_NAME);
    fs::write(&installed, b"replacement").unwrap();
    restore_relay_binary(&installed, Some(b"original")).unwrap();
    assert_eq!(fs::read(&installed).unwrap(), b"original");
    restore_relay_binary(&installed, None).unwrap();
    restore_relay_binary(&installed, None).unwrap();
    assert!(!installed.exists());
}

#[test]
fn registration_refresh_triggers_on_binary_change_or_stale_definition() {
    // Fresh install always writes registration.
    assert!(should_refresh_registration(false, false, false));
    assert!(should_refresh_registration(false, true, true));
    // Binary changed during upgrade (#76): MUST refresh even when reuse_registration is true.
    assert!(should_refresh_registration(true, false, true));
    // Same binary, stale Task XML / plist / systemd unit: MUST refresh.
    assert!(should_refresh_registration(true, true, false));
    // Same binary AND current registration: safe to skip rewrite and just restart.
    assert!(!should_refresh_registration(true, true, true));

    let dst = Path::new(r"C:\ProgramData\AntigravityBypassRussia\ag_dns.exe");
    let current = windows_task_xml(dst);
    assert!(windows_task_xml_is_current(Some(&current), dst));
    assert!(!windows_task_xml_is_current(None, dst));
    // Stale legacy task XML without PT5M watchdog / Priority 5 / RestartOnFailure.
    let stale = r#"<Task><Actions><Exec><Command>"C:\ProgramData\AntigravityBypassRussia\ag_dns.exe"</Command><Arguments>--dns-forwarder</Arguments></Exec></Actions></Task>"#;
    assert!(!windows_task_xml_is_current(Some(stale), dst));
    // Task XML pointing to an old binary path must be refreshed.
    let old_path_xml = windows_task_xml(Path::new(r"C:\OldDir\ag_dns.exe"));
    assert!(!windows_task_xml_is_current(Some(&old_path_xml), dst));

    // UTF-16LE BOM and UTF-8 XML decoding.
    let mut utf16 = vec![0xFFu8, 0xFE];
    for u in current.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(decode_task_xml_bytes(&utf16).as_deref(), Some(current.as_str()));
    assert_eq!(decode_task_xml_bytes(current.as_bytes()).as_deref(), Some(current.as_str()));

    let plist = macos_launchd_plist(
        Path::new("/Library/Application Support/AntigravityBypassRussia/ag_dns"),
        Path::new("/Library/Application Support/AntigravityBypassRussia"),
    );
    assert!(plist.contains(LAUNCHD_LABEL));
    assert!(plist.contains(FORWARDER_FLAG));

    let unit = linux_systemd_unit(Path::new("/var/lib/antigravity_bypass_russia/ag_dns"));
    assert!(unit.contains("ExecStart=/var/lib/antigravity_bypass_russia/ag_dns --dns-forwarder"));
    assert!(unit.contains("--linux-dns-apply"));
}

/// While setup stops, replaces and restarts the service, the task's
/// five-minute watchdog trigger must not start the old binary in between.
/// The marker goes stale after two minutes, so a setup that crashed does not
/// keep the service down.
#[cfg(windows)]
const MAINTENANCE_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

#[cfg(windows)]
fn maintenance_marker() -> PathBuf {
    install_dir().join("maintenance")
}

/// True while setup is updating the service; a watchdog start then exits.
#[cfg(windows)]
pub fn maintenance_active() -> bool {
    marker_fresh(&maintenance_marker(), MAINTENANCE_LIMIT)
}

#[cfg(windows)]
fn marker_fresh(path: &Path, limit: std::time::Duration) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|modified| modified.elapsed().is_ok_and(|age| age < limit))
}

#[cfg(windows)]
struct Maintenance;

#[cfg(windows)]
impl Maintenance {
    fn begin() -> Self {
        let _ = fs::write(maintenance_marker(), b"setup\n");
        Self
    }
}

#[cfg(windows)]
impl Drop for Maintenance {
    fn drop(&mut self) {
        let _ = fs::remove_file(maintenance_marker());
    }
}

pub fn enable(reuse_registration: bool, replacement_attempted: &mut bool) -> Result<(), String> {
    let dir = install_dir();
    #[cfg(windows)]
    windows_acl::ensure_hardened_install_dir(&dir)?;
    #[cfg(not(windows))]
    fs::create_dir_all(&dir).map_err(|e| {
        format!(
            "Не удалось создать директорию службы {}: {}",
            dir.display(),
            e
        )
    })?;

    #[cfg(windows)]
    {
        windows_acl::reject_reparse_point_if_exists(&installed_exe())?;
        windows_acl::reject_reparse_point_if_exists(&maintenance_marker())?;
    }
    #[cfg(windows)]
    let maintenance = Maintenance::begin();
    let src = std::env::current_exe()
        .map_err(|e| format!("Не удалось определить путь к текущему exe: {}", e))?;
    let dst = installed_exe();

    // On macOS the installed copy is re-signed: compare with the recorded source.
    #[cfg(target_os = "macos")]
    let up_to_date = dst.exists() && installed_from_source(&dst, &src) == Some(true);
    #[cfg(not(target_os = "macos"))]
    let up_to_date = dst.exists() && same_file_bytes(&src, &dst);
    if !up_to_date {
        let staged = prepare_service_binary(&src, &dst)?;
        finish_prepared_service_binary(&staged)?;
        *replacement_attempted = true;
        // RestartOnFailure is set: end the task before stop_worker kills it.
        #[cfg(target_os = "windows")]
        let _ = crate::system::command::output("schtasks", ["/End", "/TN", TASK_NAME]);
        #[cfg(target_os = "macos")]
        {
            unload_mac_job()?;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if linux_has_systemd() && Path::new(SYSTEMD_SERVICE).exists() {
                linux_systemctl(&["stop", SYSTEMD_LABEL])?;
            }
        }

        stop_worker()?;

        let mut copy_res = Err(std::io::Error::new(std::io::ErrorKind::Other, "init"));
        for attempt in 0..20 {
            // Rename on the same filesystem replaces the old binary atomically.
            // A failed attempt keeps both the old binary and the staged copy.
            copy_res = fs::rename(&staged, &dst);
            if copy_res.is_ok() {
                break;
            }
            if attempt % 5 == 0 {
                #[cfg(target_os = "windows")]
                let _ = crate::system::command::output("schtasks", ["/End", "/TN", TASK_NAME]);
                stop_worker()?;
            }
            // stop_worker waits for exit; the image file can stay locked briefly.
            std::thread::sleep(std::time::Duration::from_millis(100));
        }

        copy_res.map_err(|e| {
            format!(
                "Не удалось заменить бинарник службы ({} -> {}): {}",
                src.display(),
                dst.display(),
                e
            )
        })?;
        // Without the record the next run only reinstalls the same binary
        // and the dashboard shows no version warning: not a setup failure.
        #[cfg(target_os = "macos")]
        if let Err(error) = record_installed_source(&dst, &src) {
            crate::net::relay::log_event(&format!(
                "Не удалось записать версию DNS-службы: {error}"
            ));
        }
    }

    *replacement_attempted = true;
    #[cfg(target_os = "windows")]
    {
        // A worker is a separate process: updating iface.conf/network-user.json
        // cannot invalidate its in-memory caches. Restart on every successful
        // setup, and refresh the Task Scheduler XML whenever the binary changed
        // or the registered task definition is stale (#76).
        stop_windows_worker()?;
        let reg_current = reuse_registration
            && up_to_date
            && query_windows_task_xml_raw()
                .and_then(|bytes| decode_task_xml_bytes(&bytes))
                .is_some_and(|xml| windows_task_xml_is_current(Some(&xml), &dst));
        if !should_refresh_registration(reuse_registration, up_to_date, reg_current) {
            // The service started now must not see the marker and exit.
            drop(maintenance);
            return start();
        }
        let task_xml = windows_task_xml(&dst);
        let encoded = encode_utf16le_bom(&task_xml);
        import_windows_task_xml_bytes(&dir, &encoded)?;

        drop(maintenance);
        let started = crate::system::command::output("schtasks", ["/Run", "/TN", TASK_NAME])
            .map_err(|e| format!("Запуск DNS-службы: {e}"))?;
        if !started.status.success() {
            return Err(format!(
                "Не запустить DNS-службу ({}): {} {}",
                started.status,
                String::from_utf8_lossy(&started.stderr).trim(),
                String::from_utf8_lossy(&started.stdout).trim()
            ));
        }
    }

    #[cfg(target_os = "macos")]
    {
        unload_mac_job()?;
        let plist_content = macos_launchd_plist(&dst, &dir);
        let reg_current = reuse_registration
            && up_to_date
            && fs::read_to_string(LAUNCHD_PLIST).ok().as_deref() == Some(plist_content.as_str());
        if !should_refresh_registration(reuse_registration, up_to_date, reg_current) {
            return load_mac_job();
        }
        write_macos_plist(plist_content.as_bytes())?;
        load_mac_job()?;
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let unit_content = linux_systemd_unit(&dst);

        if linux_has_systemd() {
            let reg_current = reuse_registration
                && up_to_date
                && fs::read_to_string(SYSTEMD_SERVICE).ok().as_deref()
                    == Some(unit_content.as_str());
            if !should_refresh_registration(reuse_registration, up_to_date, reg_current) {
                return linux_systemctl(&["restart", SYSTEMD_LABEL]);
            }
            crate::system::fs_utils::robust_write_file(
                Path::new(SYSTEMD_SERVICE),
                unit_content.as_bytes(),
            )
            .map_err(|e| e.to_string())?;
            linux_systemctl(&["daemon-reload"])?;
            linux_systemctl(&["enable", SYSTEMD_LABEL])?;
            linux_systemctl(&["restart", SYSTEMD_LABEL])?;
        } else {
            stop_worker()?;
            linux_spawn_worker()?;
        }
    }

    Ok(())
}

#[cfg(any(target_os = "macos", test))]
struct LaunchctlOutcome {
    success: bool,
    stderr: String,
}

#[cfg(any(target_os = "macos", test))]
fn load_mac_job_with<F, L>(mut run: F, mut log: L) -> Result<(), String>
where
    F: FnMut(&[&str]) -> Result<LaunchctlOutcome, String>,
    L: FnMut(&str),
{
    let target = format!("system/{LAUNCHD_LABEL}");
    // Clear any stale disabled override before bootstrapping so launchd
    // actually starts the daemon (#89).
    match run(&["enable", &target]) {
        Ok(out) if !out.success && !out.stderr.trim().is_empty() => {
            log(&format!("launchctl enable {target}: {}", out.stderr.trim()));
        }
        Err(err) => {
            log(&format!("launchctl enable {target}: {err}"));
        }
        _ => {}
    }

    let bootstrap_err = match run(&["bootstrap", "system", LAUNCHD_PLIST]) {
        Ok(out) if out.success => {
            // Force immediate start (killing any stale instance) rather than
            // waiting on launchd throttling.
            match run(&["kickstart", "-k", &target]) {
                Ok(kout) if !kout.success => {
                    let detail = kout.stderr.trim();
                    if !detail.is_empty() {
                        log(&format!(
                            "launchctl kickstart -k {target} (после bootstrap): {detail}"
                        ));
                    }
                }
                Err(err) => {
                    log(&format!(
                        "launchctl kickstart -k {target} (после bootstrap): {err}"
                    ));
                }
                _ => {}
            }
            return Ok(());
        }
        Ok(out) => out.stderr.trim().to_string(),
        Err(err) => err,
    };
    if !bootstrap_err.is_empty() {
        log(&format!("launchctl bootstrap system: {bootstrap_err}"));
    }

    let fallback = run(&["load", "-w", LAUNCHD_PLIST])
        .map_err(|e| format!("launchctl load failed: {e}"))?;
    if fallback.success {
        match run(&["kickstart", "-k", &target]) {
            Ok(kout) if !kout.success && !kout.stderr.trim().is_empty() => {
                log(&format!(
                    "launchctl kickstart -k {target} (после load -w): {}",
                    kout.stderr.trim()
                ));
            }
            Err(err) => {
                log(&format!(
                    "launchctl kickstart -k {target} (после load -w): {err}"
                ));
            }
            _ => {}
        }
        Ok(())
    } else {
        let fb_err = fallback.stderr.trim();
        let mut detail = String::new();
        if !bootstrap_err.is_empty() {
            detail.push_str(&format!("bootstrap: {bootstrap_err}"));
        }
        if !fb_err.is_empty() {
            if !detail.is_empty() {
                detail.push_str("; ");
            }
            detail.push_str(&format!("load -w: {fb_err}"));
        }
        if detail.is_empty() {
            Err("Не удалось загрузить LaunchDaemon через launchctl".into())
        } else {
            Err(format!(
                "Не удалось загрузить LaunchDaemon через launchctl ({detail})"
            ))
        }
    }
}

#[cfg(target_os = "macos")]
fn load_mac_job() -> Result<(), String> {
    load_mac_job_with(
        |args| {
            crate::system::command::output("launchctl", args)
                .map(|out| LaunchctlOutcome {
                    success: out.status.success(),
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                })
                .map_err(|e| e.to_string())
        },
        crate::net::relay::log_event,
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_has_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_systemctl(args: &[&str]) -> Result<(), String> {
    let out =
        crate::system::command::output("systemctl", args).map_err(|e| format!("systemctl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemctl {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_spawn_worker() -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while running_state()? {
        if std::time::Instant::now() >= deadline {
            return Err("Прежний DNS-процесс ещё работает; повторный запуск отменён".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::process::Command::new(installed_exe())
        .arg(FORWARDER_FLAG)
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Запуск DNS-службы: {e}"))?;
    if !crate::net::wait_for_ready(std::time::Duration::from_secs(4), crate::net::relay_ready) {
        return Err("DNS-служба Linux не подтвердила готовность; DNS не переключён".into());
    }
    Ok(())
}

#[cfg(windows)]
fn stop_windows_worker() -> Result<(), String> {
    let _ = crate::system::command::output("schtasks", ["/End", "/TN", TASK_NAME]);
    if running_state()? {
        stop_worker()?;
    }
    for _ in 0..20 {
        if !running_state()? {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err("Прежняя DNS-служба ещё работает; повторный запуск отменён".into())
}

pub fn start() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let out = crate::system::command::output("schtasks", ["/Run", "/TN", TASK_NAME])
            .map_err(|e| format!("Ошибка запуска службы: {}", e))?;
        if out.status.success() {
            for _ in 0..10 {
                std::thread::sleep(std::time::Duration::from_millis(50));
                if running_state()? {
                    return Ok(());
                }
            }
        }
        Err("Служба не перешла в состояние выполнения".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let out = crate::system::command::output("launchctl", ["start", LAUNCHD_LABEL])
            .map_err(|e| format!("Ошибка launchctl: {}", e))?;
        if out.status.success() {
            Ok(())
        } else {
            Err("launchctl start failed".to_string())
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if linux_has_systemd() {
            linux_systemctl(&["start", SYSTEMD_LABEL])
        } else if running_state()? {
            Ok(())
        } else {
            linux_spawn_worker()
        }
    }
}

pub fn disable() -> Result<(), String> {
    // Unknown state must not authorize removal of the service or DNS settings.
    registered_state()?;
    running_state()?;
    #[cfg(target_os = "windows")]
    {
        let _ = crate::system::command::output("schtasks", ["/End", "/TN", TASK_NAME]);
        let _ = crate::system::command::output("schtasks", ["/Delete", "/TN", TASK_NAME, "/F"]);
    }
    #[cfg(target_os = "macos")]
    {
        unload_mac_job()?;
        if Path::new(LAUNCHD_PLIST).exists() {
            fs::remove_file(LAUNCHD_PLIST).map_err(|e| format!("Удаление plist: {e}"))?;
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if linux_has_systemd() && Path::new(SYSTEMD_SERVICE).exists() {
            linux_systemctl(&["stop", SYSTEMD_LABEL])?;
            linux_systemctl(&["disable", SYSTEMD_LABEL])?;
        }
        if Path::new(SYSTEMD_SERVICE).exists() {
            fs::remove_file(SYSTEMD_SERVICE).map_err(|e| e.to_string())?;
            if linux_has_systemd() {
                linux_systemctl(&["daemon-reload"])?;
            }
        }
    }

    stop_worker()?;

    for _ in 0..20 {
        if !running_state()? {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if running_state()? || registered_state()? {
        return Err(
            "Служба ещё активна; восстановление сетевых файлов отменено до её остановки".into(),
        );
    }

    // Keep state/backups until their owners have verified restoration. Never delete this tree.
    let installed = installed_exe();
    if std::env::current_exe().ok().as_ref() != Some(&installed) && installed.exists() {
        fs::remove_file(&installed).map_err(|e| format!("Не удалить бинарник службы: {e}"))?;
    }
    Ok(())
}
