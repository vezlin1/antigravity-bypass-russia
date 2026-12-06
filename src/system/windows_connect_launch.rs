//! Start the CONNECT helper in the Explorer user's desktop and security context.
use super::{powershell, privilege, user_context};
use crate::net::windows_connect;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const FLAG: &str = "--connect-launch";

/// Hosts excluded from the ephemeral local CONNECT proxy so OAuth token refreshes
/// never fail with `proxyconnect tcp: connection refused` if the launcher exits (#70).
pub const CONNECT_NO_PROXY: &str =
    "localhost,127.0.0.1,::1,oauth2.googleapis.com,accounts.google.com";

/// Lightweight Windows Job Object wrapper that tracks every process in the launched
/// Antigravity process tree (Electron launcher + renderer + `language_server`) so the
/// ephemeral CONNECT proxy stays alive until the last descendant exits (#70).
mod job_object {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::HANDLE;

    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION: u32 = 1;

    #[repr(C)]
    struct JobObjectBasicAccountingInformation {
        total_user_time: i64,
        total_kernel_time: i64,
        this_period_total_user_time: i64,
        this_period_total_kernel_time: i64,
        total_page_fault_count: u32,
        total_processes: u32,
        active_processes: u32,
        total_terminated_processes: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(security_attributes: *const c_void, name: *const u16) -> HANDLE;
        fn AssignProcessToJobObject(job: HANDLE, process: HANDLE) -> i32;
        fn QueryInformationJobObject(
            job: HANDLE,
            info_class: u32,
            info: *mut c_void,
            info_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    pub(super) struct ProcessJob(OwnedHandle);

    impl ProcessJob {
        pub(super) fn create() -> Option<Self> {
            let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if raw.is_null() {
                None
            } else {
                Some(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
            }
        }

        pub(super) fn assign(&self, process_handle: HANDLE) -> bool {
            unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), process_handle) != 0 }
        }

        pub(super) fn active_processes(&self) -> Option<u32> {
            let mut info: JobObjectBasicAccountingInformation = unsafe { std::mem::zeroed() };
            let ok = unsafe {
                QueryInformationJobObject(
                    self.0.as_raw_handle(),
                    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                    (&mut info as *mut JobObjectBasicAccountingInformation).cast(),
                    std::mem::size_of::<JobObjectBasicAccountingInformation>() as u32,
                    std::ptr::null_mut(),
                )
            };
            (ok != 0).then_some(info.active_processes)
        }
    }
}

struct LaunchedApp {
    child: Child,
    job: Option<job_object::ProcessJob>,
}

impl LaunchedApp {
    fn has_active_processes(&self) -> bool {
        self.job
            .as_ref()
            .and_then(job_object::ProcessJob::active_processes)
            .is_some_and(|count| count > 0)
    }

    fn wait_until_tree_exits(mut self) -> Result<(), String> {
        self.child.wait().map_err(|error| error.to_string())?;
        // Keep the local CONNECT proxy alive while child processes (e.g. Electron
        // workers or `language_server`) outlive the initial launcher PID (#70).
        while self.has_active_processes() {
            std::thread::sleep(Duration::from_millis(250));
        }
        Ok(())
    }
}

pub enum DesktopLaunch {
    Started,
    AlreadyRunning,
    NotInstalled,
    ElevatedSession(String),
}

/// The process token is the user's only token: there is no filtered
/// counterpart to fall back to. This holds with UAC disabled and for the
/// built-in Administrator account (Admin Approval Mode off) with UAC enabled.
/// A token elevated through a UAC prompt reports `TokenElevationTypeFull`.
fn unfiltered_admin_session() -> bool {
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevationType, TokenElevationTypeDefault, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut kind = 0i32;
    let mut length = 0;
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevationType,
            (&mut kind as *mut i32).cast(),
            std::mem::size_of_val(&kind) as u32,
            &mut length,
        )
    };
    read != 0 && kind == TokenElevationTypeDefault
}

fn desktop_app() -> Option<PathBuf> {
    crate::core::detector::find_installations()
        .into_iter()
        .flat_map(|folder| {
            [
                folder.join("Antigravity.exe"),
                folder.join("Antigravity IDE.exe"),
            ]
        })
        .find(|path| path.is_file())
}

fn ps_string(value: &str) -> String {
    let characters: Vec<_> = value.encode_utf16().map(|unit| unit.to_string()).collect();
    format!("[string]::new([char[]]@({}))", characters.join(","))
}

fn start_explorer_helper(exe: &Path, args: &[&OsStr]) -> Result<(), String> {
    let wide =
        privilege::windows_arguments(args.iter().map(|arg| arg.encode_wide().collect()).collect());
    let args = String::from_utf16(&wide[..wide.len() - 1])
        .map_err(|_| "Не удалось передать путь в Explorer")?;
    let exe = exe
        .to_str()
        .ok_or("Путь к утилите не поддерживается Explorer")?;
    let script = format!(
        r#"
$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject Shell.Application
$folder = 0
$root = $null
$handle = 0
$desktop = $shell.Windows().FindWindowSW([ref]$folder, [ref]$root, 8, [ref]$handle, 1)
if ($null -eq $desktop) {{ throw 'Explorer desktop unavailable' }}
$desktop.Document.Application.ShellExecute({}, {}, '', 'open', 0)
"#,
        ps_string(exe),
        ps_string(&args)
    );
    let output = powershell::output(&script).map_err(|error| error.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err("Explorer не смог запустить CONNECT в сеансе пользователя".into())
    }
}

/// Earlier versions opened Gemini and AI Studio in a separate Chrome profile
/// kept in the settings folder. That browser is no longer started; remove
/// what it left behind. Best effort: a Chrome still using it keeps it until
/// the next run.
pub fn remove_retired_browser_profile() {
    let directory = crate::net::config::directory();
    let profile = directory.join("connect-chrome");
    if profile.exists() {
        if let Err(error) = fs::remove_dir_all(&profile) {
            crate::net::relay::log_event(&format!("Старый профиль Chrome не удалён: {error}"));
        }
    }
    let _ = fs::remove_file(directory.join("connect-browser.lock"));
}

pub fn launch_desktop() -> Result<DesktopLaunch, String> {
    launch_in_session("app", desktop_app().is_some())
}

fn launch_in_session(kind: &str, installed: bool) -> Result<DesktopLaunch, String> {
    if !installed {
        return Ok(DesktopLaunch::NotInstalled);
    }
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let sid = user_context::profile_sid()?;
    let directory = crate::net::config::directory();
    fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    let temporary = tempfile::Builder::new()
        .prefix("connect-launch-")
        .tempdir_in(directory)
        .map_err(|e| e.to_string())?;
    let receipt = temporary.path().join("result");
    start_explorer_helper(
        &current,
        &[
            OsStr::new(FLAG),
            OsStr::new(kind),
            OsStr::new(&sid),
            receipt.as_os_str(),
        ],
    )?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match fs::read_to_string(&receipt) {
            Ok(result) if result == "ready\n" => return Ok(DesktopLaunch::Started),
            Ok(result) if result == "already-running\n" => {
                return Ok(DesktopLaunch::AlreadyRunning)
            }
            Ok(result) if result.starts_with("elevated: ") => {
                return Ok(DesktopLaunch::ElevatedSession(
                    result["elevated: ".len()..].trim().to_owned(),
                ));
            }
            Ok(result) if result.starts_with("error: ") => {
                return Err(result["error: ".len()..].trim().to_owned());
            }
            Ok(_) => {} // The helper may still be writing its acknowledgement.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
        if Instant::now() >= deadline {
            return Err("Запуск CONNECT в сеансе пользователя не подтвердился".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The Antigravity App or IDE, started with the local proxy.
fn start() -> Result<LaunchedApp, String> {
    let executable = desktop_app().ok_or("Antigravity App или IDE не найдены")?;
    if !super::file_lock::running_applications(std::slice::from_ref(&executable))?.is_empty() {
        return Err("Закройте открытый Antigravity перед запуском через CONNECT".into());
    }
    let vpn_fallback = windows_connect::fallback_available();
    if vpn_fallback {
        windows_connect::verify_fallback(crate::net::provider::DAILY_CLOUD_CODE)?;
    }
    let port = windows_connect::listen(false).map_err(|e| format!("Локальный CONNECT: {e}"))?;
    let mut command = Command::new(&executable);
    if let Some(directory) = executable.parent() {
        command.current_dir(directory);
    }
    command
        .arg(format!("--proxy-pac-url=http://127.0.0.1:{port}/proxy.pac"))
        .arg("--disable-quic")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let proxy = format!("http://127.0.0.1:{port}");
    command
        .env("HTTP_PROXY", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("NO_PROXY", CONNECT_NO_PROXY)
        .env_remove("ALL_PROXY");
    if vpn_fallback {
        command.env(
            "CLOUD_CODE_URL",
            "https://daily-cloudcode-pa.googleapis.com",
        );
    }
    let job = job_object::ProcessJob::create();
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    let assigned_job = job.filter(|j| j.assign(child.as_raw_handle()));
    std::thread::sleep(Duration::from_millis(350));
    let exited_early = child.try_wait().map_err(|e| e.to_string())?.is_some();
    let launched = LaunchedApp {
        child,
        job: assigned_job,
    };
    if exited_early && !launched.has_active_processes() {
        return Err("Клиент завершил запуск, проверьте уже открытые экземпляры".into());
    }
    Ok(launched)
}

pub fn run(args: &[OsString]) -> Result<(), String> {
    let (kind, receipt) = match args {
        [kind] => (kind, None),
        [kind, sid, receipt] => {
            if sid != OsStr::new(&user_context::profile_sid()?) {
                return Err("CONNECT запущен в другом профиле Windows".into());
            }
            let receipt = Path::new(receipt);
            if !receipt.parent().is_some_and(Path::is_dir) {
                return Err("Ожидание запуска CONNECT уже завершилось".into());
            }
            (kind, Some(receipt))
        }
        _ => return Err("Использование: --connect-launch app".into()),
    };
    let previously_enabled = windows_connect::enabled();
    // When Explorer itself runs with the user's only (unfiltered) admin token,
    // as with UAC off or the built-in Administrator, allow its same-profile
    // handoff, keeping the regular elevation guard elsewhere.
    let blocked_by_elevation =
        privilege::is_admin() && !(receipt.is_some() && unfiltered_admin_session());
    let started = if blocked_by_elevation {
        Err("CONNECT запустился с правами администратора. Нужен обычный пользовательский сеанс Windows.".into())
    } else if receipt.is_none() && !previously_enabled {
        Err("Сначала включите CONNECT через пункт [1] утилиты".into())
    } else if kind == "app" {
        if receipt.is_some() {
            windows_connect::enable().and_then(|()| start())
        } else {
            start()
        }
    } else {
        Err("Использование: --connect-launch app".into())
    };
    if let Some(receipt) = receipt {
        if started.is_err() && !previously_enabled && !blocked_by_elevation {
            let _ = windows_connect::disable();
        }
        let message = match &started {
            Ok(_) => "ready\n".to_owned(),
            Err(error) if blocked_by_elevation => format!("elevated: {error}\n"),
            Err(error) => format!("error: {error}\n"),
        };
        if let Err(error) = super::fs_utils::robust_write_file(receipt, message.as_bytes()) {
            crate::net::relay::log_event(&format!("Подтверждение запуска CONNECT: {error}"));
        }
    }
    started?.wait_until_tree_exits()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_no_proxy_excludes_loopback_and_google_oauth_hosts() {
        let items: Vec<&str> = CONNECT_NO_PROXY.split(',').collect();
        for required in [
            "localhost",
            "127.0.0.1",
            "::1",
            "oauth2.googleapis.com",
            "accounts.google.com",
        ] {
            assert!(
                items.contains(&required),
                "CONNECT_NO_PROXY missing {required}: {CONNECT_NO_PROXY}"
            );
        }
    }

    #[test]
    fn job_object_tracks_child_tree_past_initial_launcher_exit() {
        use std::os::windows::process::CommandExt;
        let job = job_object::ProcessJob::create().expect("CreateJobObjectW should succeed");
        // Spawn a parent PowerShell launcher that spawns a background child sleeping
        // ~1.5s and then exits immediately (mimicking Electron launcher + language_server).
        let child = super::powershell::command()
            .unwrap()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Milliseconds 150; Start-Process -NoNewWindow -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Milliseconds 1200'",
            ])
            .creation_flags(0x0800_0000)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert!(job.assign(child.as_raw_handle()));
        let started = Instant::now();
        let launched = LaunchedApp {
            child,
            job: Some(job),
        };
        launched.wait_until_tree_exits().unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(1000),
            "Job Object returned too early ({elapsed:?}) before background child exited"
        );
        assert!(
            elapsed < Duration::from_secs(15),
            "Job Object waited unexpectedly long ({elapsed:?})"
        );
    }
}
