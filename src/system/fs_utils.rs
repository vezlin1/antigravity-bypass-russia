use std::{fs, io::Write, path::Path};

/// Never truncate the destination on a failed replacement.
pub fn robust_write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    let temp = prepared_file(path, data)?;
    temp.persist(path).map_err(|e| {
        let holders = super::file_lock::holders(&[path.to_path_buf()]).unwrap_or_default();
        let action = if holders.is_empty() {
            "Проверьте права на файл, атрибут «только чтение» и защиту антивируса".to_string()
        } else { format!("Файл используется: {}. Сохраните работу, закройте эти приложения и повторите откат", holders.join(", ")) };
        format!(
            "Атомарная замена {} не удалась: {}. {}",
            path.display(),
            e.error, action
        )
    })?;
    Ok(())
}

pub(super) fn prepared_file(path: &Path, data: &[u8]) -> Result<tempfile::NamedTempFile, String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    prepared_file_in(path, data, parent)
}

pub(super) fn prepared_file_in(
    path: &Path,
    data: &[u8],
    directory: &Path,
) -> Result<tempfile::NamedTempFile, String> {
    let mut temp = tempfile::NamedTempFile::new_in(directory)
        .map_err(|e| format!("Временный файл в {}: {e}", directory.display()))?;
    temp.write_all(data).map_err(|e| e.to_string())?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err("Цель записи не является обычным файлом".into());
            }
            temp.as_file()
                .set_permissions(metadata.permissions())
                .map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                match_owner(temp.as_file(), &metadata)?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Root creates settings on behalf of the desktop user. A fresh file
            // inherits its parent's owner, while NamedTempFile keeps mode 0600.
            #[cfg(unix)]
            {
                let parent = path.parent().unwrap_or_else(|| Path::new("."));
                let metadata = fs::metadata(parent).map_err(|e| e.to_string())?;
                match_owner(temp.as_file(), &metadata)?;
            }
        }
        Err(error) => return Err(error.to_string()),
    }
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    Ok(temp)
}

/// Replace only the expected file. A competing updater's destination is never
/// overwritten; an interrupted move has a durable recovery copy.
pub fn guarded_write_file(
    path: &Path,
    expected: Option<&[u8]>,
    after: Option<&[u8]>,
) -> Result<(), String> {
    super::guarded_io::replace(path, expected, after)
}

pub fn guarded_write_file_with_open_files(
    path: &Path,
    expected: Option<&[u8]>,
    after: Option<&[u8]>,
) -> Result<(), String> {
    super::guarded_io::replace_with_open_files(path, expected, after)
}

pub fn recover_pending(path: &Path) -> Result<(), String> {
    super::guarded_io::recover_pending(path)
}

#[cfg(unix)]
fn match_owner(file: &fs::File, owner: &fs::Metadata) -> Result<(), String> {
    use std::os::unix::{fs::MetadataExt, io::AsRawFd};
    let actual = file.metadata().map_err(|e| e.to_string())?;
    if (actual.uid(), actual.gid()) != (owner.uid(), owner.gid())
        && unsafe { libc::fchown(file.as_raw_fd(), owner.uid(), owner.gid()) } != 0
    {
        return Err(format!(
            "Не сохранить владельца: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(any(unix, test))]
fn should_repair_root_owner(
    dir_uid: u32,
    euid: u32,
    target_owner: Option<(u32, u32)>,
) -> Option<(u32, u32)> {
    if dir_uid == 0 && euid == 0 {
        target_owner.filter(|(uid, _)| *uid != 0)
    } else {
        None
    }
}

#[cfg(unix)]
fn invoking_non_root_owner(path: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    if let Some(parent) = path.parent() {
        if let Ok(meta) = fs::metadata(parent) {
            if meta.uid() != 0 {
                return Some((meta.uid(), meta.gid()));
            }
        }
    }
    if let Ok(home) = crate::system::user_context::home() {
        if path.starts_with(&home) {
            if let Ok(meta) = fs::metadata(&home) {
                if meta.uid() != 0 {
                    return Some((meta.uid(), meta.gid()));
                }
            }
        }
    }
    None
}

#[cfg(unix)]
fn apply_directory_owner(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    use std::os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    };
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
        .map_err(|e| e.to_string())?;
    let actual = file.metadata().map_err(|e| e.to_string())?;
    if (actual.uid(), actual.gid()) != (uid, gid)
        && unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0
    {
        return Err(format!(
            "Не сохранить владельца: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub(super) fn inherit_directory_owner(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some((uid, gid)) = invoking_non_root_owner(path) {
            return apply_directory_owner(path, uid, gid);
        }
        let metadata = fs::metadata(path.parent().ok_or("Нет родителя каталога")?)
            .map_err(|e| e.to_string())?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path)
            .map_err(|e| e.to_string())?;
        match_owner(&file, &metadata)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(unix)]
fn repair_existing_directory_owner(path: &Path, existing: &fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let euid = unsafe { libc::geteuid() };
    let target = invoking_non_root_owner(path);
    if let Some((uid, gid)) = should_repair_root_owner(existing.uid(), euid, target) {
        apply_directory_owner(path, uid, gid)?;
    }
    Ok(())
}

pub(crate) fn create_private_directory(path: &Path) -> Result<(), String> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let mut builder = builder;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => inherit_directory_owner(path),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                    #[cfg(unix)]
                    repair_existing_directory_owner(path, &meta)?;
                    Ok(())
                }
                _ => Err("Каталог backup не является обычным каталогом".into()),
            }
        }
        Err(error) => Err(format!("Backup: {error}")),
    }
}

pub fn post_write_hook(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let is_macho_target = path.extension().map_or(true, |ext| {
            ext != "js" && ext != "json" && ext != "asar" && ext != "bak"
        });
        let path_str = path.to_str().unwrap_or_default();
        if is_macho_target {
            let res = crate::system::command::output(
                "codesign",
                [
                    "--force",
                    "--sign",
                    "-",
                    "--preserve-metadata=entitlements,requirements,flags",
                    path_str,
                ],
            );
            let res = res.map_err(|e| format!("codesign: {e}"))?;
            if !res.status.success() {
                return Err(format!(
                    "codesign: {}",
                    String::from_utf8_lossy(&res.stderr).trim()
                ));
            }
            let verify =
                crate::system::command::output("codesign", ["--verify", "--strict", path_str])
                    .map_err(|e| e.to_string())?;
            if !verify.status.success() {
                return Err(format!(
                    "Проверка подписи службы: {}",
                    String::from_utf8_lossy(&verify.stderr).trim()
                ));
            }
        }
        if let Err(error) = remove_quarantine(path) {
            crate::diagnostics::attempt::note_xattr_error(path, &error);
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
    Ok(())
}

#[cfg(target_os = "macos")]
fn remove_quarantine(path: &Path) -> std::io::Result<()> {
    use std::{ffi::CString, io, os::unix::ffi::OsStrExt};
    let path = CString::new(path.as_os_str().as_bytes())?;
    // MACL and provenance are owned by macOS. Touch only this staged file's
    // quarantine attribute, and treat an absent attribute as success.
    if unsafe {
        libc::removexattr(
            path.as_ptr(),
            c"com.apple.quarantine".as_ptr(),
            libc::XATTR_NOFOLLOW,
        )
    } == 0
    {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOATTR) {
        Ok(())
    } else {
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_owned_existing_dir_is_repaired_only_when_elevated_with_non_root_user() {
        // Root-owned directory created under sudo (#105): repair to invoking user.
        assert_eq!(
            should_repair_root_owner(0, 0, Some((501, 20))),
            Some((501, 20))
        );
        // Already owned by a non-root user: leave untouched.
        assert_eq!(should_repair_root_owner(501, 0, Some((501, 20))), None);
        // Process is not root: cannot chown.
        assert_eq!(should_repair_root_owner(0, 501, Some((501, 20))), None);
        // System directory with no non-root invoking user context: leave root-owned.
        assert_eq!(should_repair_root_owner(0, 0, None), None);
        assert_eq!(should_repair_root_owner(0, 0, Some((0, 0))), None);
    }

    #[test]
    fn create_private_directory_is_idempotent_and_rejects_regular_files() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("AntigravityBypass");
        create_private_directory(&dir).unwrap();
        assert!(dir.is_dir());
        // AlreadyExists path must succeed cleanly.
        create_private_directory(&dir).unwrap();

        let file = temp.path().join("not-a-dir");
        fs::write(&file, b"data").unwrap();
        assert!(create_private_directory(&file).is_err());
    }
}
