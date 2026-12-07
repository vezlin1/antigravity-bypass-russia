use std::path::Path;
#[cfg(target_os = "macos")]
use std::{
    ffi::{CString, OsStr},
    fs, io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt, fs::OpenOptionsExt},
    path::{Component, PathBuf},
};

/// Bit `0x0040` (`QTN_FLAG_USER_APPROVED`) is set by macOS once the user has
/// launched and approved a quarantined `.app` bundle at least once.
const QUARANTINE_USER_APPROVED_BIT: u32 = 0x0040;

pub(crate) fn bundle(path: &Path) -> Option<&Path> {
    path.ancestors()
        .filter(|part| {
            part.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        })
        .last()
}

/// Parse the leading hex flags field of a `com.apple.quarantine` xattr value
/// (`<hex_flags>;<timestamp>;<agent>;<uuid>`). Returns `Some(raw_flags)` when
/// active quarantine flags are set without user approval (`0x0040`), e.g. `0181`.
pub(crate) fn unapproved_quarantine_flags(value: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(value).ok()?;
    let trimmed = text.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return None;
    }
    let raw_flags = trimmed.split(';').next()?.trim();
    if raw_flags.is_empty() || raw_flags.len() > 8 {
        return None;
    }
    let flags = u32::from_str_radix(raw_flags, 16).ok()?;
    if flags != 0 && (flags & QUARANTINE_USER_APPROVED_BIT) == 0 {
        Some(raw_flags.to_string())
    } else {
        None
    }
}

fn format_unapproved_quarantine_error(app: &Path, raw_flags: &str) -> String {
    format!(
        "Приложение {} ещё не открывалось после загрузки (com.apple.quarantine: {raw_flags}). Сначала один раз откройте Antigravity, закройте ⌘Q и повторите настройку.",
        app.display()
    )
}

fn check_unapproved_quarantine_with(
    app_path: &Path,
    read_xattr: impl FnOnce(&Path) -> Result<Option<Vec<u8>>, String>,
) -> Result<(), String> {
    let Some(app) = bundle(app_path) else {
        return Ok(());
    };
    let Some(raw) = read_xattr(app)? else {
        return Ok(());
    };
    if let Some(flags) = unapproved_quarantine_flags(&raw) {
        return Err(format_unapproved_quarantine_error(app, &flags));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn read_quarantine_xattr(path: &Path) -> Result<Option<Vec<u8>>, String> {
    const MAX_XATTR_LEN: usize = 4096;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| "Некорректный путь приложения".to_string())?;
    let name = c"com.apple.quarantine".as_ptr();
    for _ in 0..3 {
        let needed = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                name,
                std::ptr::null_mut(),
                0,
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        if needed < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOATTR | libc::ENOENT | libc::ENOTSUP | libc::EPERM | libc::EACCES)
            ) {
                return Ok(None);
            }
            return Err(format!(
                "Проверка com.apple.quarantine для {}: {err}",
                path.display()
            ));
        }
        if needed == 0 {
            return Ok(Some(Vec::new()));
        }
        let len = (needed as usize).min(MAX_XATTR_LEN);
        let mut buf = vec![0u8; len];
        let read = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                name,
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        if read < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ERANGE) {
                continue;
            }
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOATTR | libc::ENOENT | libc::ENOTSUP | libc::EPERM | libc::EACCES)
            ) {
                return Ok(None);
            }
            return Err(format!(
                "Чтение com.apple.quarantine для {}: {err}",
                path.display()
            ));
        }
        buf.truncate(read as usize);
        return Ok(Some(buf));
    }
    Ok(None)
}

/// Strictly read-only check for an unapproved macOS Gatekeeper quarantine flag
/// (`com.apple.quarantine` without bit `0x0040`, e.g. `0181`). Never removes or
/// modifies extended attributes.
#[cfg(target_os = "macos")]
#[allow(dead_code)]
pub fn check_unapproved_quarantine(app_path: &Path) -> Result<(), String> {
    check_unapproved_quarantine_with(app_path, read_quarantine_xattr)
}

#[cfg(target_os = "macos")]
pub(crate) fn resolved_file(path: &Path) -> io::Result<PathBuf> {
    Ok(fs::canonicalize(parent(path))?.join(path.file_name().ok_or(io::ErrorKind::InvalidInput)?))
}

#[cfg(target_os = "macos")]
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Ask the kernel under the same TCC identity as the writer. No truncation,
/// file creation or attribute changes are needed to detect a denied write.
#[cfg(target_os = "macos")]
pub(crate) fn check_write_access(path: &Path) -> Result<(), String> {
    if bundle(path).is_none() {
        return Ok(());
    }
    fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map(|_| ())
        .map_err(|error| {
            if error.raw_os_error() == Some(libc::EPERM) {
                format!(
                    "Защита «Управление приложениями» запретила запись в {}: {error}",
                    path.display()
                )
            } else {
                format!("Проверка записи в {}: {error}", path.display())
            }
        })
}

#[cfg(target_os = "macos")]
pub(super) fn backup_directory(path: &Path) -> Result<Option<PathBuf>, String> {
    if bundle(path).is_none() {
        return Ok(None);
    }
    let path = resolved_file(path).map_err(|error| error.to_string())?;
    let key = super::journal::digest(path.as_os_str().as_bytes());
    Ok(Some(
        super::user_context::home()?
            .join("Library/Application Support/AntigravityBypass/patch-backups")
            .join(key),
    ))
}

#[cfg(target_os = "macos")]
pub(super) fn create_backup_parents(directory: &Path) -> Result<(), String> {
    let backups = parent(directory);
    let data = parent(backups);
    fs::create_dir_all(parent(data)).map_err(|error| error.to_string())?;
    super::fs_utils::create_private_directory(data)?;
    super::fs_utils::create_private_directory(backups)
}

/// Sibling of the *outer* bundle, so even a helper .app does not stage inside
/// the IDE. This location survives an interrupted write and is on its volume.
#[cfg(target_os = "macos")]
pub(crate) fn transactions(app: &Path) -> PathBuf {
    let key = super::journal::digest(app.file_name().unwrap_or_default().as_bytes());
    parent(app).join(format!(".antigravity-bypass-{key}"))
}

#[cfg(target_os = "macos")]
pub(crate) fn transaction_directory_exists(directory: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.is_dir() => Ok(true),
        Ok(_) => Err("Каталог подготовки не является обычным каталогом".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("Каталог подготовки: {error}")),
    }
}

#[cfg(target_os = "macos")]
pub(super) fn create_transactions(app: &Path, path: &Path) -> Result<PathBuf, String> {
    let directory = transactions(app);
    let volume = |path: &Path| fs::metadata(path).map(|metadata| metadata.dev());
    let target_volume = volume(parent(path)).map_err(|error| error.to_string())?;
    if volume(parent(app)).map_err(|error| error.to_string())? != target_volume {
        return Err("Рядом с приложением нет каталога для атомарной замены на томе файла".into());
    }
    super::fs_utils::create_private_directory(&directory)?;
    if volume(&directory).map_err(|error| error.to_string())? != target_volume {
        return Err("Каталог подготовки находится на другом томе; файл сохранён".into());
    }
    Ok(directory)
}

#[cfg(target_os = "macos")]
pub(super) fn rename_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Move a service directory out of the bundle in one rename. Returns the
/// archive (`recovered-*`) that now holds it as `original`.
#[cfg(target_os = "macos")]
pub(super) fn archive_legacy(path: &Path, source: &Path) -> Result<PathBuf, String> {
    let app = bundle(path).ok_or("Не найден бандл для переноса служебных файлов")?;
    let directory = create_transactions(app, path)?;
    let archive = tempfile::Builder::new()
        .prefix("recovered-")
        .tempdir_in(directory)
        .map_err(|error| error.to_string())?;
    fs::rename(source, archive.path().join("original")).map_err(|error| error.to_string())?;
    Ok(archive.keep())
}

/// Remove finished transactions and archives next to `app`, then the
/// directory itself once it is empty. A transaction without `COMMITTED` is
/// never touched: it is what recovers an interrupted write. A finished one
/// is kept while its saved old file is still open by another process.
/// Deleting a name never deletes data that is reachable under another name.
#[cfg(target_os = "macos")]
pub(crate) fn prune_transactions(app: &Path) {
    let directory = transactions(app);
    let Ok(entries) = fs::read_dir(&directory) else {
        return;
    };
    for entry in entries.flatten() {
        let is_dir = entry
            .file_type()
            .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink());
        if is_dir && finished_transaction(&entry.path()) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    let _ = fs::remove_dir(&directory);
}

#[cfg(target_os = "macos")]
fn finished_transaction(dir: &Path) -> bool {
    // `recovered-*/original` holds a transaction moved out of an old bundle.
    let archived = dir.join("original");
    let root = if archived.is_dir() {
        archived
    } else {
        dir.to_path_buf()
    };
    if !root.join("COMMITTED").is_file() {
        return false;
    }
    let captured = root.join("captured");
    !captured.exists()
        || super::file_lock::holders(&[captured]).is_ok_and(|holders| holders.is_empty())
}

/// Translate a recovery marker without following a symlink into another
/// installation. The caller still checks the target name and file format.
#[cfg(target_os = "macos")]
pub(crate) fn pending_target(app: &Path, marker: &[u8]) -> Option<PathBuf> {
    let relative = Path::new(OsStr::from_bytes(marker));
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return None;
    }
    let target = fs::canonicalize(app).ok()?.join(relative);
    (resolved_file(&target).ok()? == target).then_some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_flag_parser_distinguishes_unapproved_approved_and_empty() {
        // 0181 / 0081: quarantine set, user-approved bit 0x0040 NOT set -> unapproved.
        assert_eq!(
            unapproved_quarantine_flags(
                b"0181;65f1a2b3;Chrome;12345678-1234-1234-1234-1234567890AB"
            )
            .as_deref(),
            Some("0181")
        );
        assert_eq!(
            unapproved_quarantine_flags(b"0081;65f1a2b3;Safari;\0").as_deref(),
            Some("0081")
        );
        assert_eq!(
            unapproved_quarantine_flags(b"0181").as_deref(),
            Some("0181")
        );

        // 01c1 / 00c1 / 0040: user-approved bit 0x0040 IS set -> approved.
        assert_eq!(
            unapproved_quarantine_flags(
                b"01c1;65f1a2b3;Chrome;12345678-1234-1234-1234-1234567890AB"
            ),
            None
        );
        assert_eq!(
            unapproved_quarantine_flags(b"00c1;65f1a2b3;Safari;"),
            None
        );
        assert_eq!(
            unapproved_quarantine_flags(b"0040;65f1a2b3;Finder;"),
            None
        );

        // Empty, cleared (0000), or malformed -> not flagged as unapproved.
        assert_eq!(unapproved_quarantine_flags(b""), None);
        assert_eq!(unapproved_quarantine_flags(b"  \0\n "), None);
        assert_eq!(unapproved_quarantine_flags(b"0000;65f1a2b3;Safari;"), None);
        assert_eq!(unapproved_quarantine_flags(b";65f1a2b3;Safari;"), None);
        assert_eq!(unapproved_quarantine_flags(b"zzzz;65f1a2b3;Safari;"), None);
    }

    #[test]
    fn check_unapproved_quarantine_targets_outer_bundle_and_returns_actionable_error() {
        let target = Path::new("/Applications/Antigravity.app/Contents/Resources/bin/language_server");
        let mut queried = None;
        let err = check_unapproved_quarantine_with(target, |app| {
            queried = Some(app.to_path_buf());
            Ok(Some(b"0181;65f1a2b3;Chrome;UUID".to_vec()))
        })
        .unwrap_err();
        assert_eq!(
            queried.as_deref(),
            Some(Path::new("/Applications/Antigravity.app"))
        );
        assert!(
            err.contains("Сначала один раз откройте Antigravity, закройте ⌘Q и повторите настройку"),
            "{err}"
        );
        assert!(err.contains("0181"), "{err}");

        // Approved quarantine passes cleanly.
        assert!(check_unapproved_quarantine_with(target, |_| {
            Ok(Some(b"01c1;65f1a2b3;Chrome;UUID".to_vec()))
        })
        .is_ok());

        // Absent quarantine attribute passes cleanly.
        assert!(check_unapproved_quarantine_with(target, |_| Ok(None)).is_ok());

        // Standalone non-bundle binaries are ignored without invoking xattr read.
        let mut called = false;
        assert!(check_unapproved_quarantine_with(Path::new("/usr/local/bin/agy"), |_| {
            called = true;
            Ok(Some(b"0181;65f1a2b3;curl;".to_vec()))
        })
        .is_ok());
        assert!(!called);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pruning_keeps_pending_transactions_and_removes_the_empty_directory() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("Antigravity.app");
        fs::create_dir_all(app.join("Contents/Resources/bin")).unwrap();
        let directory = transactions(&app);
        let done = directory.join(".language_server.ag-transaction-done");
        let pending = directory.join(".language_server.ag-transaction-pending");
        let archived = directory.join("recovered-old/original");
        for dir in [&done, &pending, &archived] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(
            done.join("PENDING"),
            b"Contents/Resources/bin/language_server",
        )
        .unwrap();
        fs::write(done.join("COMMITTED"), b"complete").unwrap();
        fs::write(
            pending.join("PENDING"),
            b"Contents/Resources/bin/language_server",
        )
        .unwrap();
        fs::write(pending.join("captured"), b"original").unwrap();
        fs::write(archived.join("COMMITTED"), b"destination preserved").unwrap();

        prune_transactions(&app);
        assert!(!done.exists());
        assert!(!directory.join("recovered-old").exists());
        assert_eq!(fs::read(pending.join("captured")).unwrap(), b"original");

        fs::remove_dir_all(&pending).unwrap();
        prune_transactions(&app);
        assert!(!directory.exists());
        // Nothing to clean is not an error.
        prune_transactions(&app);
    }
}
