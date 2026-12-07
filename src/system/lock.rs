#[cfg(target_os = "windows")]
static MUTEX_HANDLE: std::sync::atomic::AtomicPtr<std::ffi::c_void> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

#[cfg(any(unix, test))]
const UNIX_LOCK_FILENAME: &str = "antigravity-bypass-russia.lock";

/// Select lock file candidates on Unix:
/// - When running as `root` (`euid == 0`), use root-only runtime directories
///   (`/run/` on Linux, `/var/run/` on macOS) and never fall back to `/tmp`.
/// - When running unprivileged (read-only commands / tests), prefer an absolute
///   `XDG_RUNTIME_DIR` and fall back to a per-UID file in `temp_dir`.
#[cfg(any(unix, test))]
fn unix_lock_candidates(
    euid: u32,
    is_macos: bool,
    xdg_runtime_dir: Option<&std::path::Path>,
    temp_dir: &std::path::Path,
) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    if euid == 0 {
        if is_macos {
            vec![PathBuf::from("/var/run").join(UNIX_LOCK_FILENAME)]
        } else {
            vec![
                PathBuf::from("/run").join(UNIX_LOCK_FILENAME),
                PathBuf::from("/var/run").join(UNIX_LOCK_FILENAME),
            ]
        }
    } else {
        let mut candidates = Vec::new();
        if let Some(runtime) = xdg_runtime_dir.filter(|dir| dir.is_absolute()) {
            candidates.push(runtime.join(UNIX_LOCK_FILENAME));
        }
        candidates.push(temp_dir.join(format!("antigravity-bypass-russia-{euid}.lock")));
        candidates
    }
}

#[cfg(any(unix, test))]
fn validate_lock_stat(is_regular_file: bool, file_uid: u32, expected_uid: u32) -> bool {
    is_regular_file && file_uid == expected_uid
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum UnixLockError {
    Contended,
    Unavailable,
    UnsafeTarget,
}

#[cfg(unix)]
fn acquire_unix_lock(
    path: &std::path::Path,
    expected_uid: u32,
) -> Result<std::fs::File, UnixLockError> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|err| {
            if err.raw_os_error() == Some(libc::ELOOP) {
                UnixLockError::UnsafeTarget
            } else {
                UnixLockError::Unavailable
            }
        })?;

    // Inspect the opened file descriptor (fstat) to avoid TOCTOU races.
    let meta = file.metadata().map_err(|_| UnixLockError::UnsafeTarget)?;
    if !validate_lock_stat(meta.is_file(), meta.uid(), expected_uid) {
        return Err(UnixLockError::UnsafeTarget);
    }

    let fd = file.as_raw_fd();
    let ret = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if ret != 0 {
        return Err(UnixLockError::Contended);
    }
    Ok(file)
}

pub fn check_single_instance() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::sync::atomic::Ordering;

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateMutexW(
                lpMutexAttributes: *mut std::ffi::c_void,
                bInitialOwner: i32,
                lpName: *const u16,
            ) -> *mut std::ffi::c_void;
            fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
            fn GetLastError() -> u32;
        }

        const ERROR_ALREADY_EXISTS: u32 = 183;
        let name: Vec<u16> = OsStr::new("Global\\AntigravityBypassRussia_Instance_Lock")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let handle = CreateMutexW(std::ptr::null_mut(), 1, name.as_ptr());
            if handle.is_null() {
                return false;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return false;
            }
            MUTEX_HANDLE.store(handle, Ordering::SeqCst);
            true
        }
    }

    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        let xdg_runtime = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
        let temp_dir = std::env::temp_dir();
        let candidates = unix_lock_candidates(
            euid,
            cfg!(target_os = "macos"),
            xdg_runtime.as_deref(),
            &temp_dir,
        );
        for path in candidates {
            match acquire_unix_lock(&path, euid) {
                Ok(file) => {
                    // Retain lock descriptor until termination (`O_CLOEXEC` prevents child inheritance).
                    std::mem::forget(file);
                    return true;
                }
                Err(UnixLockError::Contended | UnixLockError::UnsafeTarget) => return false,
                Err(UnixLockError::Unavailable) => continue,
            }
        }
        false
    }

    #[cfg(not(any(target_os = "windows", unix)))]
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn root_uses_runtime_directories_and_never_falls_back_to_tmp() {
        let tmp = Path::new("/tmp");
        let linux_root = unix_lock_candidates(0, false, Some(Path::new("/run/user/0")), tmp);
        assert_eq!(
            linux_root,
            vec![
                PathBuf::from("/run/antigravity-bypass-russia.lock"),
                PathBuf::from("/var/run/antigravity-bypass-russia.lock"),
            ]
        );
        assert!(!linux_root.iter().any(|p| p.starts_with("/tmp")));

        let macos_root = unix_lock_candidates(0, true, None, tmp);
        assert_eq!(
            macos_root,
            vec![PathBuf::from("/var/run/antigravity-bypass-russia.lock")]
        );
        assert!(!macos_root.iter().any(|p| p.starts_with("/tmp")));
    }

    #[test]
    fn non_root_prefers_absolute_xdg_runtime_dir_and_falls_back_to_per_uid_temp_lock() {
        let tmp = std::env::temp_dir();
        let abs_runtime = tmp.join("runtime-1000");
        let with_xdg = unix_lock_candidates(1000, false, Some(&abs_runtime), &tmp);
        assert_eq!(
            with_xdg,
            vec![
                abs_runtime.join(UNIX_LOCK_FILENAME),
                tmp.join("antigravity-bypass-russia-1000.lock"),
            ]
        );

        let relative = unix_lock_candidates(501, true, Some(Path::new("relative/dir")), &tmp);
        assert_eq!(
            relative,
            vec![tmp.join("antigravity-bypass-russia-501.lock")]
        );
    }

    #[test]
    fn validate_lock_stat_enforces_regular_file_and_exact_owner_uid() {
        assert!(validate_lock_stat(true, 0, 0));
        assert!(validate_lock_stat(true, 1000, 1000));
        assert!(!validate_lock_stat(false, 0, 0));
        assert!(!validate_lock_stat(true, 1000, 0));
        assert!(!validate_lock_stat(true, 0, 1000));
    }

    #[cfg(unix)]
    #[test]
    fn unix_lock_enforces_exclusivity_cloexec_owner_and_rejects_symlinks() {
        use std::os::unix::{fs::symlink, io::AsRawFd};

        let dir = tempfile::tempdir().unwrap();
        let euid = unsafe { libc::geteuid() };

        // Symlink must be rejected via O_NOFOLLOW.
        let target = dir.path().join("real.lock");
        std::fs::write(&target, b"").unwrap();
        let link = dir.path().join("link.lock");
        symlink(&target, &link).unwrap();
        assert_eq!(
            acquire_unix_lock(&link, euid).unwrap_err(),
            UnixLockError::UnsafeTarget
        );

        // Wrong expected UID must be rejected.
        let lock_path = dir.path().join("app.lock");
        let wrong_uid = if euid == 0 { 1 } else { 0 };
        assert_eq!(
            acquire_unix_lock(&lock_path, wrong_uid).unwrap_err(),
            UnixLockError::UnsafeTarget
        );

        // Acquire lock, check FD_CLOEXEC, verify contention, then drop and re-acquire.
        let held = acquire_unix_lock(&lock_path, euid).unwrap();
        let fd_flags = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(fd_flags, -1);
        assert_ne!(fd_flags & libc::FD_CLOEXEC, 0);
        assert_eq!(
            acquire_unix_lock(&lock_path, euid).unwrap_err(),
            UnixLockError::Contended
        );
        drop(held);
        let reacquired = acquire_unix_lock(&lock_path, euid).unwrap();
        drop(reacquired);
    }
}
