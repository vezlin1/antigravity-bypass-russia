use std::process::Command;

#[cfg(windows)]
#[derive(Clone)]
pub struct RunningProcess {
    pub pid: u32,
    pub parent: u32,
    pub executable: std::path::PathBuf,
}

#[cfg(windows)]
struct Handle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn image_path(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buffer = vec![0u16; 32768];
    let mut length = buffer.len() as u32;
    if unsafe {
        windows_sys::Win32::System::Threading::QueryFullProcessImageNameW(
            handle,
            0,
            buffer.as_mut_ptr(),
            &mut length,
        )
    } == 0
    {
        return None;
    }
    Some(std::ffi::OsString::from_wide(&buffer[..length as usize]).into())
}

#[cfg(windows)]
pub fn snapshot() -> Result<Vec<RunningProcess>, String> {
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::{Diagnostics::ToolHelp::*, Threading::*},
    };
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(format!(
            "Список процессов: {}",
            std::io::Error::last_os_error()
        ));
    }
    let handle = Handle(raw);
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut result = Vec::new();
    let mut more = unsafe { Process32FirstW(handle.0, &mut entry) };
    while more != 0 {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID) };
        let executable = if raw.is_null() {
            None
        } else {
            image_path(Handle(raw).0)
        };
        // Keep parent links even when a protected process cannot be inspected.
        result.push(RunningProcess {
            pid: entry.th32ProcessID,
            parent: entry.th32ParentProcessID,
            executable: executable.unwrap_or_default(),
        });
        more = unsafe { Process32NextW(handle.0, &mut entry) };
    }
    Ok(result)
}

#[cfg(windows)]
pub fn ancestor_pids(processes: &[RunningProcess], current: u32) -> std::collections::HashSet<u32> {
    let mut protected = std::collections::HashSet::new();
    let mut pid = current;
    while pid != 0 && protected.insert(pid) {
        match processes.iter().find(|p| p.pid == pid) {
            Some(p) => pid = p.parent,
            None => break,
        }
    }
    protected
}

#[cfg(all(test, windows))]
mod shutdown_tests {
    fn query_only_child() -> (super::Handle, std::process::Child) {
        use windows_sys::Win32::System::Threading::*;
        let child = crate::system::powershell::command()
            .unwrap()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            ])
            .spawn()
            .unwrap();
        // Deliberately omit PROCESS_TERMINATE to reproduce an access denial.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                child.id(),
            )
        };
        assert!(!raw.is_null());
        (super::Handle(raw), child)
    }

    #[test]
    fn denied_termination_is_success_when_process_finishes_shortly_afterward() {
        let (handle, mut child) = query_only_child();
        let pid = child.id();
        let finishing = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            child.kill().unwrap();
            child.wait().unwrap();
        });
        let result = super::terminate_handle(handle.0, pid);
        finishing.join().unwrap();
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn denied_termination_remains_error_if_process_is_still_running() {
        let (handle, mut child) = query_only_child();
        let result = super::terminate_handle(handle.0, child.id());
        let running = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(running);
        assert!(result.unwrap_err().contains("os error 5"));
    }

    #[test]
    fn protects_patcher_terminal_and_ide_ancestors_without_protecting_siblings() {
        let processes: Vec<_> = [(10, 20), (20, 30), (30, 40), (40, 40), (50, 30)]
            .into_iter()
            .map(|(pid, parent)| super::RunningProcess {
                pid,
                parent,
                executable: Default::default(),
            })
            .collect();
        let protected = super::ancestor_pids(&processes, 10);
        assert_eq!(protected, [10, 20, 30, 40].into_iter().collect());
        assert!(!protected.contains(&50));
    }
}

#[cfg(windows)]
pub fn terminate_verified(process: &RunningProcess) -> Result<(), String> {
    use windows_sys::Win32::{Foundation::ERROR_INVALID_PARAMETER, System::Threading::*};
    if process.pid == std::process::id() {
        return Err("Нельзя завершить процесс патчера".into());
    }
    let raw = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            process.pid,
        )
    };
    if raw.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            return Ok(());
        }
        return Err(format!("Доступ к PID {}: {error}", process.pid));
    }
    let handle = Handle(raw);
    // Validate through the very handle being terminated, not a name/task tree.
    if unsafe { WaitForSingleObject(handle.0, 0) } == 0 {
        return Ok(());
    }
    if image_path(handle.0).as_ref() != Some(&process.executable) {
        return Err(format!(
            "Процесс PID {} изменился; повторите операцию",
            process.pid
        ));
    }
    terminate_handle(handle.0, process.pid)
}

#[cfg(windows)]
fn terminate_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
    pid: u32,
) -> Result<(), String> {
    use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
    if unsafe { TerminateProcess(handle, 0) } == 0 {
        // ERROR_ACCESS_DENIED also occurs during an asynchronous exit. Preserve
        // the original error, then allow the process to reach its signaled state.
        let error = std::io::Error::last_os_error();
        if unsafe { WaitForSingleObject(handle, 1000) } == 0 {
            return Ok(());
        }
        return Err(format!("Завершение PID {}: {}", pid, error));
    }
    unsafe {
        WaitForSingleObject(handle, 1000);
    }
    Ok(())
}

#[inline]
pub fn no_window(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[cfg(target_os = "macos")]
pub fn stop_process_by_name(process_name: &str) {
    let _ = crate::system::command::output("killall", ["-9", process_name]);
    let _ = crate::system::command::output("pkill", ["-9", "-x", process_name]);
}

/// One Toolhelp row: PID, parent PID and the lower-cased image file name.
#[cfg(any(windows, test))]
#[derive(Clone)]
struct ProcessEntry {
    pid: u32,
    parent: u32,
    image: String,
}

#[cfg(windows)]
fn process_entries() -> Result<Vec<ProcessEntry>, String> {
    use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE, System::Diagnostics::ToolHelp::*};
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(format!(
            "Список процессов: {}",
            std::io::Error::last_os_error()
        ));
    }
    let snapshot = Handle(raw);
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut entries = Vec::new();
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    while more != 0 {
        let length = entry
            .szExeFile
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(entry.szExeFile.len());
        entries.push(ProcessEntry {
            pid: entry.th32ProcessID,
            parent: entry.th32ParentProcessID,
            image: String::from_utf16_lossy(&entry.szExeFile[..length]).to_lowercase(),
        });
        more = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    Ok(entries)
}

#[cfg(any(windows, test))]
fn matches_image(entry: &ProcessEntry, image: &str, own_pid: u32) -> bool {
    entry.pid != 0 && entry.pid != own_pid && entry.image.eq_ignore_ascii_case(image)
}

/// Matching processes first, then all of their descendants, as `taskkill /T /IM`
/// selects them. The current process is never included.
#[cfg(any(windows, test))]
fn process_tree(entries: &[ProcessEntry], image: &str, own_pid: u32) -> Vec<u32> {
    let mut selected: Vec<u32> = entries
        .iter()
        .filter(|entry| matches_image(entry, image, own_pid))
        .map(|entry| entry.pid)
        .collect();
    let mut next = 0;
    while next < selected.len() {
        let parent = selected[next];
        next += 1;
        for entry in entries {
            if entry.parent == parent
                && entry.pid != 0
                && entry.pid != own_pid
                && entry.pid != parent
                && !selected.contains(&entry.pid)
            {
                selected.push(entry.pid);
            }
        }
    }
    selected
}

/// Whether a process with this image file name runs from `expected`. The
/// rule matches `terminate_image_tree`, so a same-named copy elsewhere (a dev
/// build, an unpacked archive) neither counts as the service nor blocks it.
/// A process whose path cannot be read (a SYSTEM service seen without admin
/// rights) counts as running, as a name match always did.
#[cfg(windows)]
pub fn image_running_at(image: &str, expected: &std::path::Path) -> Result<bool, String> {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let own_pid = std::process::id();
    Ok(process_entries()?
        .iter()
        .filter(|entry| matches_image(entry, image, own_pid))
        .any(|entry| {
            let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.pid) };
            if raw.is_null() {
                return true;
            }
            let handle = Handle(raw);
            image_path(handle.0).is_none_or(|path| same_image_path(&path, expected))
        }))
}

/// Descendants of `roots` that are provably theirs. Windows reuses PIDs, so a
/// recorded parent PID may now belong to an unrelated, newer process: a child
/// counts only if it was created no earlier than the parent it points to. Both
/// creation times come from handles held open, which pins each PID.
#[cfg(any(windows, test))]
fn verified_tree(
    entries: &[ProcessEntry],
    roots: &[u32],
    created: &std::collections::HashMap<u32, u64>,
    own_pid: u32,
) -> Vec<u32> {
    let mut selected: Vec<u32> = roots.to_vec();
    let mut next = 0;
    while next < selected.len() {
        let parent = selected[next];
        next += 1;
        let Some(parent_created) = created.get(&parent) else {
            continue;
        };
        for entry in entries {
            if entry.parent != parent
                || entry.pid == 0
                || entry.pid == own_pid
                || entry.pid == parent
                || selected.contains(&entry.pid)
            {
                continue;
            }
            if created
                .get(&entry.pid)
                .is_some_and(|child_created| child_created >= parent_created)
            {
                selected.push(entry.pid);
            }
        }
    }
    selected
}

/// A handle that can terminate and wait for one process, with its creation time.
#[cfg(windows)]
fn open_for_termination(pid: u32) -> Option<(Handle, u64)> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{
            GetProcessTimes, OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        },
    };
    let raw = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return None;
    }
    let handle = Handle(raw);
    // An exited process keeps its PID only while handles exist; skip it.
    if unsafe { WaitForSingleObject(handle.0, 0) } == 0 {
        return None;
    }
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
    if unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return None;
    }
    let created = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    Some((handle, created))
}

#[cfg(windows)]
fn same_image_path(actual: &std::path::Path, expected: &std::path::Path) -> bool {
    // Canonical forms also resolve 8.3 short names and differing separators.
    let canonical = |path: &std::path::Path| std::fs::canonicalize(path).unwrap_or(path.into());
    canonical(actual)
        .as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&canonical(expected).as_os_str().to_string_lossy())
}

/// Native `taskkill /F /T /IM`, restricted to provable members of the tree:
/// roots must run `expected` (when given), descendants must be newer than
/// their parent, and every process is terminated through the handle that was
/// verified. Waits up to `wait` for them to exit.
#[cfg(windows)]
pub fn terminate_image_tree(
    image: &str,
    expected: Option<&std::path::Path>,
    wait: std::time::Duration,
) -> Result<(), String> {
    use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
    let own_pid = std::process::id();
    // Open every candidate first; an open handle keeps its PID from reuse.
    let candidates = process_tree(&process_entries()?, image, own_pid);
    let mut held = std::collections::HashMap::new();
    for pid in candidates {
        if let Some(opened) = open_for_termination(pid) {
            held.insert(pid, opened);
        }
    }
    // Parent links are read again while the handles pin those PIDs.
    let entries = process_entries()?;
    let roots: Vec<u32> = entries
        .iter()
        .filter(|entry| matches_image(entry, image, own_pid))
        .filter_map(|entry| {
            let (handle, _) = held.get(&entry.pid)?;
            let path = image_path(handle.0)?;
            expected
                .is_none_or(|expected| same_image_path(&path, expected))
                .then_some(entry.pid)
        })
        .collect();
    let created = held
        .iter()
        .map(|(pid, (_, created))| (*pid, *created))
        .collect();
    let mut tree = verified_tree(&entries, &roots, &created, own_pid);
    let deadline = std::time::Instant::now() + wait;
    let mut start = 0;
    // A member may start a child between the snapshot and its own termination
    // (cmd.exe launching ping, a server launching a helper). Once the members
    // have exited, look for such children while their handles still pin the
    // PIDs, and stop them too, until a pass finds none.
    loop {
        for pid in &tree[start..] {
            if let Some((handle, _)) = held.get(pid) {
                unsafe {
                    TerminateProcess(handle.0, 1);
                }
            }
        }
        for pid in &tree[start..] {
            if let Some((handle, _)) = held.get(pid) {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                unsafe {
                    WaitForSingleObject(
                        handle.0,
                        remaining.as_millis().min(u32::MAX as u128) as u32,
                    );
                }
            }
        }
        start = tree.len();
        if std::time::Instant::now() >= deadline {
            break;
        }
        for entry in process_entries()? {
            if entry.pid == 0 || entry.pid == own_pid || tree.contains(&entry.pid) {
                continue;
            }
            let Some((_, parent_created)) = held.get(&entry.parent) else {
                continue;
            };
            let parent_created = *parent_created;
            if !tree.contains(&entry.parent) {
                continue;
            }
            if let Some(opened) = open_for_termination(entry.pid) {
                if opened.1 >= parent_created {
                    held.insert(entry.pid, opened);
                    tree.push(entry.pid);
                }
            }
        }
        if start == tree.len() {
            break;
        }
    }
    Ok(())
}

/// Detailed owner of a local UDP port (e.g. port 53) or foreign service process.
/// `executable_path` is strictly for local UI guidance and MUST NOT be serialized
/// raw into public `diagnostics.json`; use `safe_label()` / `safe_json_summary()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpPortOwner {
    pub pid: u32,
    pub name: String,
    pub bind_addr: std::net::Ipv4Addr,
    pub executable_path: Option<std::path::PathBuf>,
    pub is_our_service: bool,
    pub is_foreign_ag_dns: bool,
    pub windows_services: Vec<String>,
    pub path_category: &'static str,
}

impl UdpPortOwner {
    /// Privacy-safe summary label suitable for public `diagnostics.json`.
    /// Never exposes raw user paths or usernames.
    pub fn safe_label(&self) -> String {
        let base = sanitize_owner_name(&self.name);
        let base = if base.is_empty() {
            format!("PID {}", self.pid)
        } else {
            base
        };
        if self.is_foreign_ag_dns {
            return format!("{base} [foreign:{}] (PID {})", self.path_category, self.pid);
        }
        if !self.windows_services.is_empty() {
            let services: Vec<_> = self
                .windows_services
                .iter()
                .map(|s| sanitize_owner_name(s))
                .filter(|s| !s.is_empty())
                .take(4)
                .collect();
            if !services.is_empty() {
                return format!("{base} [{}] (PID {})", services.join(","), self.pid);
            }
        }
        if base == format!("PID {}", self.pid) {
            base
        } else {
            format!("{base} (PID {})", self.pid)
        }
    }

    /// Detailed guidance label for local interactive UI (includes full path and Windows service names).
    pub fn ui_label(&self) -> String {
        let mut details = Vec::new();
        if self.is_foreign_ag_dns {
            if let Some(path) = &self.executable_path {
                details.push(format!("сторонний обход: {}", path.display()));
            } else {
                details.push("сторонний экземпляр ag_dns".into());
            }
        } else if !self.windows_services.is_empty() {
            let formatted: Vec<_> = self
                .windows_services
                .iter()
                .map(|s| {
                    if s.eq_ignore_ascii_case("SharedAccess") {
                        "SharedAccess / ICS (Общий доступ к подключению к Интернету)".to_string()
                    } else {
                        s.clone()
                    }
                })
                .collect();
            details.push(format!("служба Windows: {}", formatted.join(", ")));
        } else if let Some(path) = &self.executable_path {
            if !path.as_os_str().is_empty() {
                details.push(path.display().to_string());
            }
        }
        if self.bind_addr != std::net::Ipv4Addr::UNSPECIFIED {
            details.push(format!("адрес {}", self.bind_addr));
        } else {
            details.push("адрес 0.0.0.0".into());
        }
        let name = if self.name.is_empty() {
            "неизвестная программа"
        } else {
            &self.name
        };
        if details.is_empty() {
            format!("{name} (PID {})", self.pid)
        } else {
            format!("{name} (PID {}, {})", self.pid, details.join("; "))
        }
    }

    /// Privacy-safe structured object suitable for public `diagnostics.json`.
    #[allow(dead_code)]
    pub fn safe_json_summary(&self) -> serde_json::Value {
        let name = sanitize_owner_name(&self.name);
        let services: Vec<_> = self
            .windows_services
            .iter()
            .map(|s| sanitize_owner_name(s))
            .filter(|s| !s.is_empty())
            .take(8)
            .collect();
        serde_json::json!({
            "name": if name.is_empty() { "unknown".to_string() } else { name },
            "pid": self.pid,
            "bind_addr": self.bind_addr.to_string(),
            "path_category": self.path_category,
            "is_our_service": self.is_our_service,
            "is_foreign_ag_dns": self.is_foreign_ag_dns,
            "services": services,
        })
    }
}

#[cfg(any(unix, test))]
fn is_same_unix_service_exe(exe: &std::path::Path, our_exe: &std::path::Path) -> bool {
    if exe == our_exe || exe.to_string_lossy() == format!("{} (deleted)", our_exe.display()) {
        return true;
    }
    if let Ok(our_canon) = std::fs::canonicalize(our_exe) {
        if exe == our_canon || exe.to_string_lossy() == format!("{} (deleted)", our_canon.display())
        {
            return true;
        }
        if let Ok(exe_canon) = std::fs::canonicalize(exe) {
            if exe_canon == our_canon {
                return true;
            }
        }
    }
    false
}

/// Maps an executable path into a closed, privacy-safe category for public JSON diagnostics.
pub fn classify_path_category(
    path: Option<&std::path::Path>,
    our_exe: &std::path::Path,
) -> &'static str {
    let Some(path) = path else {
        return "unknown";
    };
    if path.as_os_str().is_empty() {
        return "unknown";
    }
    #[cfg(windows)]
    if same_image_path(path, our_exe) {
        return "our_service";
    }
    #[cfg(unix)]
    if is_same_unix_service_exe(path, our_exe) {
        return "our_service";
    }
    #[cfg(not(any(windows, unix)))]
    if path == our_exe {
        return "our_service";
    }
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if normalized.contains("/windows/system32/") || normalized.contains("/windows/syswow64/") {
        "windows_system"
    } else if normalized.contains("/program files/") || normalized.contains("/program files (x86)/")
    {
        "program_files"
    } else if normalized.contains("/programdata/") {
        "program_data"
    } else if normalized.contains("/appdata/local/temp/")
        || normalized.contains("/temp/")
        || normalized.starts_with("/tmp/")
    {
        "temp"
    } else if normalized.contains("/users/") || normalized.contains("/home/") {
        "user_profile"
    } else if normalized.starts_with("/usr/")
        || normalized.starts_with("/bin/")
        || normalized.starts_with("/sbin/")
        || normalized.starts_with("/system/")
    {
        "system_bin"
    } else if normalized.starts_with("/library/")
        || normalized.starts_with("/opt/")
        || normalized.starts_with("/var/lib/")
    {
        "system_app"
    } else {
        "other_local"
    }
}

/// Returns whether a process with `image_name` (e.g. `winws.exe`) is currently running.
#[allow(dead_code)]
pub fn process_running_by_name(image_name: &str) -> bool {
    #[cfg(windows)]
    {
        let own_pid = std::process::id();
        process_entries()
            .map(|entries| {
                entries
                    .iter()
                    .any(|entry| matches_image(entry, image_name, own_pid))
            })
            .unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(read_dir) = std::fs::read_dir("/proc") else {
            return false;
        };
        let own_pid = std::process::id();
        for entry in read_dir.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == own_pid {
                continue;
            }
            if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                if comm.trim().eq_ignore_ascii_case(image_name) {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        crate::system::command::output("pgrep", ["-x", image_name])
            .is_ok_and(|out| out.status.code() == Some(0))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = image_name;
        false
    }
}

/// Detects any running `ag_dns.exe` / `ag_dns` launched from a directory OTHER than
/// our own `service::installed_exe()` (#92, #98). Pure read-only detection; never kills.
pub fn foreign_ag_dns_processes() -> Vec<UdpPortOwner> {
    let our_exe = crate::system::service::installed_exe();
    let expected_name = crate::system::service::EXE_NAME;
    #[cfg(windows)]
    {
        let own_pid = std::process::id();
        let Ok(processes) = snapshot() else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for process in processes {
            if process.pid == 0 || process.pid == own_pid {
                continue;
            }
            let Some(file_name) = process.executable.file_name() else {
                continue;
            };
            let name = file_name.to_string_lossy().into_owned();
            if !name.eq_ignore_ascii_case(expected_name) {
                continue;
            }
            if same_image_path(&process.executable, &our_exe) {
                continue;
            }
            let path_category = classify_path_category(Some(&process.executable), &our_exe);
            found.push(UdpPortOwner {
                pid: process.pid,
                name,
                bind_addr: std::net::Ipv4Addr::UNSPECIFIED,
                executable_path: Some(process.executable),
                is_our_service: false,
                is_foreign_ag_dns: true,
                windows_services: Vec::new(),
                path_category,
            });
        }
        found
    }
    #[cfg(target_os = "linux")]
    {
        let own_pid = std::process::id();
        let Ok(read_dir) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for entry in read_dir.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == own_pid {
                continue;
            }
            let Ok(exe) = std::fs::read_link(entry.path().join("exe")) else {
                continue;
            };
            let Some(name) = exe.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            if !name.eq_ignore_ascii_case(expected_name) {
                continue;
            }
            if is_same_unix_service_exe(&exe, &our_exe) {
                continue;
            }
            let path_category = classify_path_category(Some(&exe), &our_exe);
            found.push(UdpPortOwner {
                pid,
                name,
                bind_addr: std::net::Ipv4Addr::UNSPECIFIED,
                executable_path: Some(exe),
                is_our_service: false,
                is_foreign_ag_dns: true,
                windows_services: Vec::new(),
                path_category,
            });
        }
        found
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (our_exe, expected_name);
        Vec::new()
    }
}

/// Detailed owners bound to UDP `port` on `address` or `0.0.0.0`.
pub fn udp_port_owners_detailed(address: std::net::Ipv4Addr, port: u16) -> Vec<UdpPortOwner> {
    #[cfg(windows)]
    {
        windows_udp_owners_detailed(address, port)
    }
    #[cfg(target_os = "linux")]
    {
        crate::system::command::output("ss", ["-H", "-l", "-u", "-n", "-p"])
            .ok()
            .filter(|out| out.status.success())
            .map(|out| {
                parse_ss_owners_detailed(&String::from_utf8_lossy(&out.stdout), address, port)
            })
            .unwrap_or_default()
    }
    #[cfg(target_os = "macos")]
    {
        crate::system::command::output("lsof", ["-nP", &format!("-iUDP:{port}"), "-Fpcn"])
            .ok()
            .filter(|out| out.status.success())
            .map(|out| parse_lsof_udp_owners(&String::from_utf8_lossy(&out.stdout), address, port))
            .unwrap_or_default()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (address, port);
        Vec::new()
    }
}

/// Names of other programs bound to UDP `port` on `address` or on the
/// wildcard address, as "name (PID n)". Used to say which program blocks
/// the local DNS relay (AdGuard, VPN DNS filters, dnsmasq…). Best effort:
/// an empty list means the owner could not be determined.
/// Returns privacy-safe labels only (safe for public `diagnostics.json`).
#[allow(dead_code)]
pub fn udp_port_owners(address: std::net::Ipv4Addr, port: u16) -> Vec<String> {
    let detailed = udp_port_owners_detailed(address, port);
    let mut owners = Vec::new();
    for owner in detailed {
        let label = owner.safe_label();
        if !owners.contains(&label) {
            owners.push(label);
        }
    }
    owners
}

fn sanitize_owner_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
        .take(64)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
fn owner_label(name: &str, pid: u32) -> Option<String> {
    let name = sanitize_owner_name(name);
    (!name.is_empty()).then(|| format!("{name} (PID {pid})"))
}

#[cfg(windows)]
mod windows_scm {
    use std::collections::HashMap;
    use std::ffi::c_void;

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_WIN32: u32 = 0x0000_0030;
    const SERVICE_ACTIVE: u32 = 0x0000_0001;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SC_ENUM_PROCESS_INFO: u32 = 0;
    const ERROR_MORE_DATA: i32 = 234;

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[repr(C)]
    struct ServiceStatusProcess {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
        dw_process_id: u32,
        dw_service_flags: u32,
    }

    #[repr(C)]
    struct EnumServiceStatusProcessW {
        lp_service_name: *mut u16,
        lp_display_name: *mut u16,
        service_status_process: ServiceStatusProcess,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(
            machine_name: *const u16,
            database_name: *const u16,
            desired_access: u32,
        ) -> *mut c_void;
        fn OpenServiceW(
            sc_manager: *mut c_void,
            service_name: *const u16,
            desired_access: u32,
        ) -> *mut c_void;
        fn QueryServiceStatus(service: *mut c_void, service_status: *mut ServiceStatus) -> i32;
        fn EnumServicesStatusExW(
            sc_manager: *mut c_void,
            info_level: u32,
            service_type: u32,
            service_state: u32,
            services: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
            services_returned: *mut u32,
            resume_handle: *mut u32,
            group_name: *const u16,
        ) -> i32;
        fn CloseServiceHandle(handle: *mut c_void) -> i32;
    }

    struct ScHandle(*mut c_void);
    impl Drop for ScHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    unsafe fn read_wide_z(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 512 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }

    pub(super) fn active_services_by_pid() -> HashMap<u32, Vec<String>> {
        let mut map: HashMap<u32, Vec<String>> = HashMap::new();
        let raw = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_ENUMERATE_SERVICE,
            )
        };
        if raw.is_null() {
            return map;
        }
        let scm = ScHandle(raw);
        let mut bytes_needed = 0u32;
        let mut returned = 0u32;
        let mut resume = 0u32;
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                std::ptr::null_mut(),
                0,
                &mut bytes_needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            )
        };
        if ok != 0
            || std::io::Error::last_os_error().raw_os_error() != Some(ERROR_MORE_DATA)
            || bytes_needed == 0
        {
            return map;
        }
        // u64 backing ensures pointer alignment on 32-bit and 64-bit Windows.
        let mut buffer = vec![0u64; (bytes_needed as usize).div_ceil(8) + 16];
        let buf_len = (buffer.len() * 8) as u32;
        resume = 0;
        returned = 0;
        if unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buffer.as_mut_ptr().cast(),
                buf_len,
                &mut bytes_needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            )
        } == 0
        {
            return map;
        }
        let max_entries = (buffer.len() * 8) / std::mem::size_of::<EnumServiceStatusProcessW>();
        let entries = unsafe {
            std::slice::from_raw_parts(
                buffer.as_ptr().cast::<EnumServiceStatusProcessW>(),
                (returned as usize).min(max_entries),
            )
        };
        for entry in entries {
            let pid = entry.service_status_process.dw_process_id;
            if pid == 0 {
                continue;
            }
            let name = unsafe { read_wide_z(entry.lp_service_name) };
            if !name.is_empty() {
                let list = map.entry(pid).or_default();
                if !list
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&name))
                {
                    list.push(name);
                }
            }
        }
        map
    }

    pub(super) fn service_is_running(name: &str) -> bool {
        let raw_scm =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if raw_scm.is_null() {
            return false;
        }
        let scm = ScHandle(raw_scm);
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let raw_svc = unsafe { OpenServiceW(scm.0, wide.as_ptr(), SERVICE_QUERY_STATUS) };
        if raw_svc.is_null() {
            return false;
        }
        let svc = ScHandle(raw_svc);
        let mut status: ServiceStatus = unsafe { std::mem::zeroed() };
        let queried = unsafe { QueryServiceStatus(svc.0, &mut status) };
        queried != 0 && status.dw_current_state == SERVICE_RUNNING
    }
}

/// Checks whether a Windows service or kernel driver (e.g. `SharedAccess`, `zapret`, `WinDivert`)
/// is currently in `SERVICE_RUNNING` state.
#[cfg(windows)]
pub fn windows_service_active(service_name: &str) -> bool {
    windows_scm::service_is_running(service_name)
}

#[cfg(windows)]
fn windows_udp_owners_detailed(address: std::net::Ipv4Addr, port: u16) -> Vec<UdpPortOwner> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let mut size = 0u32;
    unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if size == 0 {
        return Vec::new();
    }
    // u32 storage keeps the table aligned for its u32 fields.
    let mut buffer = vec![0u32; (size as usize).div_ceil(4) + 1];
    size = (buffer.len() * 4) as u32;
    if unsafe {
        GetExtendedUdpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    } != 0
    {
        return Vec::new();
    }
    let count = buffer[0] as usize;
    let rows = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr().add(1).cast::<MIB_UDPROW_OWNER_PID>(),
            count.min((buffer.len() - 1) * 4 / std::mem::size_of::<MIB_UDPROW_OWNER_PID>()),
        )
    };
    let mut bindings: Vec<(u32, std::net::Ipv4Addr)> = Vec::new();
    for row in rows {
        let local = std::net::Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        if u16::from_be(row.dwLocalPort as u16) == port
            && (local == address || local.is_unspecified())
            && row.dwOwningPid != std::process::id()
        {
            let pair = (row.dwOwningPid, local);
            if !bindings.contains(&pair) {
                bindings.push(pair);
            }
        }
    }
    if bindings.is_empty() {
        return Vec::new();
    }
    let processes = snapshot().unwrap_or_default();
    let services_by_pid = windows_scm::active_services_by_pid();
    let our_exe = crate::system::service::installed_exe();
    let service_exe_name = crate::system::service::EXE_NAME;
    let mut owners = Vec::new();
    for (pid, bind_addr) in bindings {
        let process = processes.iter().find(|process| process.pid == pid);
        let executable_path = process
            .map(|p| p.executable.clone())
            .filter(|p| !p.as_os_str().is_empty());
        let name = executable_path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "неизвестная программа".into());
        let is_our_service = executable_path
            .as_deref()
            .is_some_and(|p| same_image_path(p, &our_exe));
        let is_foreign_ag_dns = name.eq_ignore_ascii_case(service_exe_name)
            && executable_path.is_some()
            && !is_our_service;
        let path_category = classify_path_category(executable_path.as_deref(), &our_exe);
        let windows_services = services_by_pid.get(&pid).cloned().unwrap_or_default();
        owners.push(UdpPortOwner {
            pid,
            name,
            bind_addr,
            executable_path,
            is_our_service,
            is_foreign_ag_dns,
            windows_services,
            path_category,
        });
    }
    owners
}

/// Parses `ss -H -l -u -n -p` lines such as
/// `UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=612,fd=13))`.
#[cfg(any(target_os = "linux", test))]
fn parse_ss_owners_detailed(
    text: &str,
    address: std::net::Ipv4Addr,
    port: u16,
) -> Vec<UdpPortOwner> {
    let our_exe = crate::system::service::installed_exe();
    let expected_name = crate::system::service::EXE_NAME;
    let mut owners = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(local) = fields.nth(3) else {
            continue;
        };
        let Some((host, local_port)) = local.rsplit_once(':') else {
            continue;
        };
        if local_port.parse::<u16>().ok() != Some(port) {
            continue;
        }
        let host = host.split('%').next().unwrap_or_default();
        let bind_addr = if host == "*" {
            std::net::Ipv4Addr::UNSPECIFIED
        } else {
            match host.parse::<std::net::Ipv4Addr>() {
                Ok(ip) if ip == address || ip.is_unspecified() => ip,
                _ => continue,
            }
        };
        let Some(users) = line.split_once("users:((").map(|(_, rest)| rest) else {
            continue;
        };
        for user in users.split("),(") {
            let mut parts = user.split(',');
            let name = parts.next().unwrap_or_default().trim_matches('"');
            let pid = parts
                .find_map(|part| part.strip_prefix("pid="))
                .and_then(|pid| pid.trim_end_matches(')').parse::<u32>().ok());
            let Some(pid) = pid.filter(|pid| *pid != std::process::id()) else {
                continue;
            };
            let clean = sanitize_owner_name(name);
            if clean.is_empty() {
                continue;
            }
            #[cfg(target_os = "linux")]
            let executable_path = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
            #[cfg(not(target_os = "linux"))]
            let executable_path: Option<std::path::PathBuf> = None;
            let is_our_service = executable_path
                .as_deref()
                .is_some_and(|exe| is_same_unix_service_exe(exe, &our_exe));
            let is_foreign_ag_dns = clean.eq_ignore_ascii_case(expected_name)
                && executable_path.is_some()
                && !is_our_service;
            let path_category = classify_path_category(executable_path.as_deref(), &our_exe);
            let owner = UdpPortOwner {
                pid,
                name: clean,
                bind_addr,
                executable_path,
                is_our_service,
                is_foreign_ag_dns,
                windows_services: Vec::new(),
                path_category,
            };
            if !owners
                .iter()
                .any(|o: &UdpPortOwner| o.pid == owner.pid && o.bind_addr == owner.bind_addr)
            {
                owners.push(owner);
            }
        }
    }
    owners
}

#[cfg(test)]
fn parse_ss_owners(text: &str, address: std::net::Ipv4Addr, port: u16) -> Vec<String> {
    let mut owners = Vec::new();
    for owner in parse_ss_owners_detailed(text, address, port) {
        let label = owner.safe_label();
        if !owners.contains(&label) {
            owners.push(label);
        }
    }
    owners
}

#[cfg(target_os = "macos")]
fn macos_pid_executable(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let length =
        unsafe { libc::proc_pidpath(pid as i32, path.as_mut_ptr().cast(), path.len() as u32) };
    if length > 0 && (length as usize) < path.len() {
        path.truncate(length as usize);
        let raw = std::path::PathBuf::from(std::ffi::OsString::from_vec(path));
        Some(std::fs::canonicalize(&raw).unwrap_or(raw))
    } else {
        None
    }
}

/// Parses `lsof -nP -iUDP:<port> -Fpcn` records on macOS.
#[cfg(any(target_os = "macos", test))]
fn parse_lsof_udp_owners(text: &str, address: std::net::Ipv4Addr, port: u16) -> Vec<UdpPortOwner> {
    let our_exe = crate::system::service::installed_exe();
    #[cfg(target_os = "macos")]
    let resolver = macos_pid_executable;
    #[cfg(not(target_os = "macos"))]
    let resolver = |_: u32| None;
    parse_lsof_udp_owners_with(
        text,
        address,
        port,
        &our_exe,
        crate::system::service::EXE_NAME,
        resolver,
    )
}

#[cfg(any(target_os = "macos", test))]
fn parse_lsof_udp_owners_with(
    text: &str,
    address: std::net::Ipv4Addr,
    port: u16,
    our_exe: &std::path::Path,
    service_exe_name: &str,
    resolve_exe: impl Fn(u32) -> Option<std::path::PathBuf>,
) -> Vec<UdpPortOwner> {
    let mut owners = Vec::new();
    let mut cur_pid: Option<u32> = None;
    let mut cur_name = String::new();
    for line in text.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            cur_pid = pid_str.trim().parse::<u32>().ok();
            cur_name.clear();
        } else if let Some(cmd) = line.strip_prefix('c') {
            cur_name = sanitize_owner_name(cmd);
        } else if let Some(net) = line.strip_prefix('n') {
            let Some(pid) = cur_pid.filter(|p| *p != std::process::id()) else {
                continue;
            };
            let local = net.split("->").next().unwrap_or(net).trim();
            let Some((host, local_port)) = local.rsplit_once(':') else {
                continue;
            };
            if local_port.parse::<u16>().ok() != Some(port) {
                continue;
            }
            let bind_addr = if host == "*" {
                std::net::Ipv4Addr::UNSPECIFIED
            } else {
                match host.parse::<std::net::Ipv4Addr>() {
                    Ok(ip) if ip == address || ip.is_unspecified() => ip,
                    _ => continue,
                }
            };
            let executable_path = resolve_exe(pid);
            let name = if !cur_name.is_empty() {
                cur_name.clone()
            } else if let Some(exe_name) = executable_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| sanitize_owner_name(&n.to_string_lossy()))
                .filter(|s| !s.is_empty())
            {
                exe_name
            } else {
                "unknown".to_string()
            };
            let is_our_service = executable_path
                .as_deref()
                .is_some_and(|exe| is_same_unix_service_exe(exe, our_exe));
            let exe_matches_service_name = executable_path
                .as_deref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(service_exe_name))
                || name.eq_ignore_ascii_case(service_exe_name);
            let is_foreign_ag_dns =
                exe_matches_service_name && executable_path.is_some() && !is_our_service;
            let path_category = classify_path_category(executable_path.as_deref(), our_exe);
            let owner = UdpPortOwner {
                pid,
                name,
                bind_addr,
                executable_path,
                is_our_service,
                is_foreign_ag_dns,
                windows_services: Vec::new(),
                path_category,
            };
            if !owners
                .iter()
                .any(|o: &UdpPortOwner| o.pid == owner.pid && o.bind_addr == owner.bind_addr)
            {
                owners.push(owner);
            }
        }
    }
    owners
}

#[cfg(test)]
mod port_owner_tests {
    use super::*;

    #[test]
    fn ss_output_reports_programs_on_the_relay_or_wildcard_address() {
        let text = "UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=612,fd=13))\n\
                    UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=900,fd=4),(\"dnsmasq\",pid=901,fd=4))\n\
                    UNCONN 0 0 127.0.0.55:5353 0.0.0.0:* users:((\"avahi\",pid=7,fd=1))\n\
                    UNCONN 0 0 [::]:53 [::]:* users:((\"v6only\",pid=8,fd=1))\n\
                    garbage\n";
        assert_eq!(
            parse_ss_owners(text, "127.0.0.55".parse().unwrap(), 53),
            vec!["dnsmasq (PID 900)", "dnsmasq (PID 901)"]
        );
        assert_eq!(
            parse_ss_owners(text, "127.0.0.53".parse().unwrap(), 53),
            vec![
                "systemd-resolve (PID 612)",
                "dnsmasq (PID 900)",
                "dnsmasq (PID 901)"
            ]
        );
        assert_eq!(
            owner_label("Ad\u{7}Guard\nSvc.exe", 5).unwrap(),
            "AdGuardSvc.exe (PID 5)"
        );
    }

    #[test]
    fn port_owner_formatting_keeps_paths_out_of_json_and_exposes_them_in_ui() {
        let our_exe = std::path::Path::new(r"C:\ProgramData\AntigravityBypassRussia\ag_dns.exe");
        let foreign_path =
            std::path::PathBuf::from(r"C:\Users\SECRET_ALICE\Downloads\ag_unlocker\ag_dns.exe");
        let category = classify_path_category(Some(&foreign_path), our_exe);
        assert_eq!(category, "user_profile");
        assert_eq!(
            classify_path_category(
                Some(std::path::Path::new(r"C:\Windows\System32\svchost.exe")),
                our_exe
            ),
            "windows_system"
        );
        assert_eq!(
            classify_path_category(
                Some(std::path::Path::new(
                    r"C:\Program Files\AdGuard\AdGuardSvc.exe"
                )),
                our_exe
            ),
            "program_files"
        );

        let foreign = UdpPortOwner {
            pid: 19164,
            name: "ag_dns.exe".into(),
            bind_addr: std::net::Ipv4Addr::new(127, 0, 0, 53),
            executable_path: Some(foreign_path.clone()),
            is_our_service: false,
            is_foreign_ag_dns: true,
            windows_services: Vec::new(),
            path_category: category,
        };
        let safe = foreign.safe_label();
        assert_eq!(safe, "ag_dns.exe [foreign:user_profile] (PID 19164)");
        assert!(!safe.contains("SECRET_ALICE"));
        let json = foreign.safe_json_summary().to_string();
        assert!(!json.contains("SECRET_ALICE"), "{json}");
        assert!(json.contains("user_profile"), "{json}");
        assert!(json.contains("\"is_foreign_ag_dns\":true"), "{json}");
        let ui = foreign.ui_label();
        assert!(ui.contains("SECRET_ALICE"), "{ui}");
        assert!(ui.contains("127.0.0.53"), "{ui}");

        let svchost = UdpPortOwner {
            pid: 3168,
            name: "svchost.exe".into(),
            bind_addr: std::net::Ipv4Addr::UNSPECIFIED,
            executable_path: Some(std::path::PathBuf::from(r"C:\Windows\System32\svchost.exe")),
            is_our_service: false,
            is_foreign_ag_dns: false,
            windows_services: vec!["SharedAccess".into()],
            path_category: "windows_system",
        };
        assert_eq!(
            svchost.safe_label(),
            "svchost.exe [SharedAccess] (PID 3168)"
        );
        assert!(svchost.ui_label().contains("ICS"));
    }

    #[test]
    fn lsof_udp_parser_detects_matching_and_wildcard_bindings() {
        let output = "p412\ncdnscrypt-proxy\nn127.0.0.1:53\np900\ncmDNSResponder\nn*:5353\np901\ncAdGuard\nn*:53\n";
        let owners = parse_lsof_udp_owners(output, "127.0.0.1".parse().unwrap(), 53);
        assert_eq!(owners.len(), 2);
        assert_eq!(owners[0].safe_label(), "dnscrypt-proxy (PID 412)");
        assert_eq!(owners[1].safe_label(), "AdGuard (PID 901)");
    }

    #[test]
    fn lsof_output_classifies_own_service_foreign_ag_dns_and_adguard() {
        let our_exe =
            std::path::Path::new("/Library/Application Support/AntigravityBypassRussia/ag_dns");
        let output = "p501\ncag_dns\nn127.0.0.1:53\n\
                      p502\ncag_dns\nn127.0.0.1:53\n\
                      p503\ncAdGuard\nn*:53\n";
        let owners = parse_lsof_udp_owners_with(
            output,
            "127.0.0.1".parse().unwrap(),
            53,
            our_exe,
            "ag_dns",
            |pid| match pid {
                501 => Some(our_exe.to_path_buf()),
                502 => Some(std::path::PathBuf::from(
                    "/Users/SECRET_ALICE/Downloads/ag_dns",
                )),
                503 => Some(std::path::PathBuf::from(
                    "/Applications/AdGuard.app/Contents/MacOS/AdGuard",
                )),
                _ => None,
            },
        );
        assert_eq!(owners.len(), 3);
        // PID 501: our own LaunchDaemon must be recognized as our service.
        assert!(owners[0].is_our_service);
        assert!(!owners[0].is_foreign_ag_dns);
        assert_eq!(owners[0].path_category, "our_service");
        // PID 502: foreign ag_dns from user folder.
        assert!(!owners[1].is_our_service);
        assert!(owners[1].is_foreign_ag_dns);
        assert_eq!(owners[1].path_category, "user_profile");
        assert!(!owners[1].safe_label().contains("SECRET_ALICE"));
        assert!(owners[1].ui_label().contains("SECRET_ALICE"));
        // PID 503: wildcard AdGuard listener.
        assert!(!owners[2].is_our_service);
        assert!(!owners[2].is_foreign_ag_dns);
        assert_eq!(owners[2].bind_addr, std::net::Ipv4Addr::UNSPECIFIED);
    }

    #[cfg(windows)]
    #[test]
    fn windows_scm_enumerates_running_services() {
        let services = windows_scm::active_services_by_pid();
        assert!(
            !services.is_empty(),
            "expected at least one running Windows service"
        );
        // Dnscache or EventLog runs on standard Windows installations.
        let any_known = services.values().flatten().any(|name| {
            name.eq_ignore_ascii_case("Dnscache")
                || name.eq_ignore_ascii_case("EventLog")
                || name.eq_ignore_ascii_case("RpcSs")
        });
        assert!(
            any_known,
            "expected core Windows services in SCM enumeration"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_reports_the_process_that_holds_a_udp_port() {
        // Another process must own the port: our own PID is excluded on purpose.
        let mut child = crate::system::powershell::command()
            .unwrap()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$u = New-Object System.Net.Sockets.UdpClient(New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse('127.0.0.77'), 0)); \
                 Write-Output $u.Client.LocalEndPoint.Port; [Console]::Out.Flush(); Start-Sleep -Seconds 20",
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.as_mut().unwrap()),
            &mut line,
        )
        .unwrap();
        let port: u16 = line.trim().parse().unwrap();
        let owners = udp_port_owners("127.0.0.77".parse().unwrap(), port);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            owners
                .iter()
                .any(|owner| owner.ends_with(&format!("(PID {})", child.id()))),
            "{owners:?}"
        );
    }
}

#[cfg(test)]
mod tree_tests {
    use super::*;

    fn entry(pid: u32, parent: u32, image: &str) -> ProcessEntry {
        ProcessEntry {
            pid,
            parent,
            image: image.into(),
        }
    }

    #[test]
    fn tree_selects_matching_images_and_descendants_but_never_self() {
        let entries = [
            entry(4, 0, "system"),
            entry(100, 4, "ag_dns.exe"),
            entry(200, 100, "powershell.exe"),
            entry(300, 200, "conhost.exe"),
            entry(400, 4, "AG_DNS.EXE"),
            entry(500, 4, "explorer.exe"),
            entry(600, 500, "powershell.exe"),
            entry(700, 100, "patcher.exe"),
            entry(800, 800, "ag_dns.exe"),
        ];
        let mut tree = process_tree(&entries, "ag_dns.exe", 700);
        tree.sort_unstable();
        assert_eq!(tree, [100, 200, 300, 400, 800]);
        assert!(process_tree(&entries, "missing.exe", 700).is_empty());
    }

    #[test]
    fn reused_parent_pid_does_not_adopt_an_older_process() {
        // 100 is the relay (created at t=50). 200 is its real child (t=60).
        // 300 recorded parent 100 long ago (t=10), before the PID was reused.
        let entries = [
            entry(100, 4, "ag_dns.exe"),
            entry(200, 100, "powershell.exe"),
            entry(250, 200, "conhost.exe"),
            entry(300, 100, "editor.exe"),
            entry(400, 300, "child-of-editor.exe"),
            entry(500, 100, "unverifiable.exe"),
        ];
        let created = [(100, 50), (200, 60), (250, 61), (300, 10), (400, 70)]
            .into_iter()
            .collect();
        let mut tree = verified_tree(&entries, &[100], &created, 1);
        tree.sort_unstable();
        // 300 is older than 100, so neither it nor its child is touched; 500
        // could not be opened and verified.
        assert_eq!(tree, [100, 200, 250]);
    }
}

#[cfg(all(test, windows))]
mod tree_windows_tests {
    #[test]
    fn same_image_name_from_another_folder_is_left_running() {
        use std::os::windows::process::CommandExt;
        let image = format!("ag_tree_other_{}.exe", std::process::id());
        let system = std::env::var_os("SystemRoot").unwrap();
        let cmd = std::path::Path::new(&system).join(r"System32\cmd.exe");
        let expected_dir = tempfile::tempdir().unwrap();
        let other_dir = tempfile::tempdir().unwrap();
        let expected = expected_dir.path().join(&image);
        let other = other_dir.path().join(&image);
        std::fs::copy(&cmd, &expected).unwrap();
        std::fs::copy(&cmd, &other).unwrap();
        let spawn = |path: &std::path::Path| {
            // No inherited handles: ping outlives a killed cmd.exe and would otherwise keep
            // the test harness's stdout open, stalling whoever reads it for ~29s.
            std::process::Command::new(path)
                .args(["/d", "/c", "ping -n 30 127.0.0.1 >nul"])
                .creation_flags(0x0800_0000)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut wanted = spawn(&expected);
        let mut stranger = spawn(&other);
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(super::image_running_at(&image, &expected).unwrap());
        super::terminate_image_tree(&image, Some(&expected), std::time::Duration::from_secs(2))
            .unwrap();
        assert!(wanted.try_wait().unwrap().is_some());
        let survived = stranger.try_wait().unwrap().is_none();
        // The copy left running is not mistaken for the stopped service, so
        // rollback and restart do not wait for it.
        let blocked = super::image_running_at(&image, &expected).unwrap();
        // Stop the stranger's whole tree (cmd.exe and its ping), not just cmd.exe.
        let _ =
            super::terminate_image_tree(&image, Some(&other), std::time::Duration::from_secs(2));
        let _ = stranger.kill();
        let _ = stranger.wait();
        assert!(survived, "a process from another folder was terminated");
        assert!(
            !blocked,
            "a process from another folder counted as the service"
        );
    }

    #[test]
    fn image_tree_termination_stops_the_process_and_its_children() {
        use std::os::windows::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let image = format!("ag_tree_test_{}.exe", std::process::id());
        let shell = dir.path().join(&image);
        let system = std::env::var_os("SystemRoot").unwrap();
        std::fs::copy(
            std::path::Path::new(&system).join(r"System32\cmd.exe"),
            &shell,
        )
        .unwrap();
        let mut parent = std::process::Command::new(&shell)
            .args(["/d", "/c", "ping -n 30 127.0.0.1 >nul"])
            .creation_flags(0x0800_0000)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let children = loop {
            let entries = super::process_entries().unwrap();
            let tree = super::process_tree(&entries, &image, std::process::id());
            if tree.len() > 1 || std::time::Instant::now() > deadline {
                break tree;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(
            children.len() > 1,
            "child process did not start: {children:?}"
        );
        assert!(super::image_running_at(&image, &shell).unwrap());

        super::terminate_image_tree(&image, Some(&shell), std::time::Duration::from_secs(2))
            .unwrap();

        assert!(parent.try_wait().unwrap().is_some());
        assert!(!super::image_running_at(&image, &shell).unwrap());
        let alive = super::process_entries().unwrap();
        for pid in &children {
            assert!(
                alive.iter().all(|entry| entry.pid != *pid),
                "PID {pid} survived"
            );
        }
        // The ping cmd.exe starts may appear after the snapshot above; it must not survive either.
        assert!(
            alive.iter().all(|entry| !(entry.parent == parent.id()
                && entry.image.eq_ignore_ascii_case("PING.EXE"))),
            "a child started during termination survived"
        );
    }
}
