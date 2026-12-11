use crate::core::asar::read_asar_package_version;
use crate::core::patcher::BinaryState;
use crate::system::env::expand_env_vars;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetKind {
    LanguageServer,
    IdeMainJs,
    IdeAsar,
    AgyCli,
}

#[derive(Debug, Clone)]
pub struct FoundTarget {
    pub path: PathBuf,
    pub kind: TargetKind,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiscoverySource {
    Manual,
    Standard,
    Path,
}

impl DiscoverySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Standard => "standard",
            Self::Path => "path",
        }
    }
}

pub(crate) fn is_agy_cli_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "agy"
            | "agy.exe"
            | "antigravity"
            | "antigravity.exe"
            | "antigravity-cli"
            | "antigravity-cli.exe"
    ) {
        return true;
    }
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    if !Path::new(stem).extension().is_none_or(|extension| {
        extension
            .to_str()
            .is_some_and(|ext| !ext.is_empty() && ext.chars().all(|c| c.is_ascii_digit()))
    }) {
        return false;
    }
    let Some(suffix) = stem
        .strip_prefix("agy-")
        .or_else(|| stem.strip_prefix("antigravity-cli-"))
    else {
        return false;
    };
    !suffix.is_empty() && suffix.split(['-', '_']).all(is_cli_suffix_token)
}

fn is_cli_suffix_token(token: &str) -> bool {
    if matches!(
        token,
        "cli"
            | "x64"
            | "x86_64"
            | "amd64"
            | "arm"
            | "arm64"
            | "aarch64"
            | "win"
            | "win32"
            | "win64"
            | "windows"
            | "mac"
            | "macos"
            | "darwin"
            | "linux"
            | "gnu"
            | "musl"
            | "universal"
    ) {
        return true;
    }
    let version = token.strip_prefix('v').unwrap_or(token);
    version.chars().next().is_some_and(|c| c.is_ascii_digit())
        && version.chars().all(|c| c.is_ascii_digit() || c == '.')
}

pub(super) const CLI_NAMES: [&str; 6] = [
    "agy.exe",
    "agy",
    "antigravity-cli.exe",
    "antigravity-cli",
    "antigravity.exe",
    "antigravity",
];

pub(crate) fn same_target_path(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    return left
        .to_string_lossy()
        .replace('/', "\\")
        .eq_ignore_ascii_case(&right.to_string_lossy().replace('/', "\\"));
    // APFS is case-insensitive by default: a listed "Antigravity.exe" and a probed
    // "antigravity.exe" are one file. Compare identity, not spelling.
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::MetadataExt;
        left == right
            || matches!(
                (std::fs::metadata(left), std::fs::metadata(right)),
                (Ok(a), Ok(b)) if a.dev() == b.dev() && a.ino() == b.ino()
            )
    }
}

#[derive(Debug, Clone, Default)]
pub struct SystemComponentsStatus {
    pub core_status: Option<BinaryState>,
    pub ide_status: Option<BinaryState>,
    pub cli_status: Option<BinaryState>,
    pub asar_version: Option<String>,
    pub has_installations: bool,
    pub ide_installations: Vec<PathBuf>,
    pub incomplete_ide_installations: Vec<PathBuf>,
    pub cli_launchers: Vec<PathBuf>,
    pub ide_cli_available: bool,
}

pub fn find_asar_in_path(root: &Path) -> Option<PathBuf> {
    let asar_candidates = [
        root.join("resources").join("app.asar"),
        root.join("resources").join("app1.asar"),
        root.join("app.asar"),
        root.join("app1.asar"),
        root.join("Contents").join("Resources").join("app.asar"),
        root.join("Contents").join("Resources").join("app1.asar"),
    ];
    asar_candidates
        .into_iter()
        .find(|p| p.exists() && p.is_file())
}

fn is_already_contained(installs: &[PathBuf], candidate: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let cand_str = candidate.to_string_lossy().to_lowercase();
        let cand_canon = std::fs::canonicalize(candidate).ok();
        installs.iter().any(|existing| {
            if existing.to_string_lossy().to_lowercase() == cand_str {
                return true;
            }
            if let (Some(c1), Some(c2)) = (&cand_canon, std::fs::canonicalize(existing).ok()) {
                if c1 == &c2 {
                    return true;
                }
            }
            false
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        installs.iter().any(|existing| existing == candidate)
    }
}

pub fn find_installations() -> Vec<PathBuf> {
    find_installations_with_sources()
        .into_iter()
        .map(|(path, _)| path)
        .collect()
}

pub fn find_installations_with_sources() -> Vec<(PathBuf, DiscoverySource)> {
    find_installations_with(super::install_paths::saved())
}

/// Whether discovery finds `path` without the user's saved paths, so that
/// forgetting a saved path does not hide it from status and rollback.
pub fn found_automatically(path: &Path) -> bool {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    find_installations_with(Vec::new()).iter().any(|(root, _)| {
        let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        path.starts_with(&root)
    })
}

fn find_installations_with(saved: Vec<PathBuf>) -> Vec<(PathBuf, DiscoverySource)> {
    let mut installs: Vec<PathBuf> = saved.into_iter().filter(|path| path.exists()).collect();
    let manual_count = installs.len();

    #[cfg(target_os = "windows")]
    {
        let candidates = [
            r"%LOCALAPPDATA%\agy",
            r"%LOCALAPPDATA%\Programs\Antigravity",
            r"%LOCALAPPDATA%\Programs\antigravity",
            r"%LOCALAPPDATA%\Programs\Antigravity IDE",
            r"%LOCALAPPDATA%\Programs\antigravity-ide",
            r"%LOCALAPPDATA%\Programs\Antigravity CLI",
            r"%LOCALAPPDATA%\Programs\antigravity-cli",
            r"%PROGRAMFILES%\Antigravity",
            r"%PROGRAMFILES%\Antigravity IDE",
            r"%PROGRAMFILES%\Antigravity CLI",
            r"%PROGRAMFILES(X86)%\Antigravity",
            r"%PROGRAMFILES(X86)%\Antigravity IDE",
            r"%PROGRAMFILES(X86)%\Antigravity CLI",
            r"%USERPROFILE%\.gemini\antigravity",
            r"%USERPROFILE%\.gemini\antigravity-ide",
            r"%USERPROFILE%\.gemini\antigravity-cli",
            r"%USERPROFILE%\.agy",
            r"%USERPROFILE%\scoop\apps\antigravity\current",
            r"%USERPROFILE%\scoop\apps\antigravity-ide\current",
            r"%USERPROFILE%\scoop\apps\agy\current",
            r"%USERPROFILE%\scoop\apps\antigravity-cli\current",
        ];
        for c in candidates {
            let p = expand_env_vars(c);
            if p.exists() && p.is_dir() && !is_already_contained(&installs, &p) {
                installs.push(p);
            }
        }

        for path in super::windows_installations::find() {
            if !is_already_contained(&installs, &path) {
                installs.push(path);
            }
        }

        let ext_roots = [
            r"%USERPROFILE%\.vscode\extensions",
            r"%USERPROFILE%\.vscode-insiders\extensions",
            r"%USERPROFILE%\.cursor\extensions",
            r"%USERPROFILE%\.windsurf\extensions",
            r"%USERPROFILE%\.vscodium\extensions",
        ];
        for ext_root_str in ext_roots {
            let ext_dir = expand_env_vars(ext_root_str);
            if ext_dir.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&ext_dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            let name = path
                                .file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .to_lowercase();
                            if (name.contains("antigravity")
                                || name.starts_with("google.antigravity"))
                                && !is_already_contained(&installs, &path)
                            {
                                installs.push(path);
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let candidates = [
            "/Applications/Antigravity.app",
            "/Applications/Antigravity IDE.app",
            "/Applications/Antigravity CLI.app",
            "/Applications/Google Antigravity.app",
            "~/Applications/Antigravity.app",
            "~/Applications/Antigravity IDE.app",
            "~/Applications/Antigravity CLI.app",
            "~/Applications/Google Antigravity.app",
            "~/Library/Application Support/Antigravity",
            "~/Library/Application Support/Antigravity IDE",
            "~/Library/Application Support/Antigravity CLI",
            "~/Library/Application Support/Google Antigravity",
            "~/.gemini/antigravity",
            "~/.gemini/antigravity-ide",
            "~/.gemini/antigravity-cli",
            "~/.agy",
            "/opt/homebrew/Caskroom/antigravity",
            "/opt/homebrew/Caskroom/antigravity-ide",
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "~/.local/bin",
        ];
        for c in candidates {
            let p = expand_env_vars(c);
            if p.is_dir() && !installs.contains(&p) {
                installs.push(p);
            }
        }

        let ext_roots = [
            "~/.vscode/extensions",
            "~/.vscode-insiders/extensions",
            "~/.cursor/extensions",
            "~/.windsurf/extensions",
            "~/.vscodium/extensions",
        ];
        for ext_root_str in ext_roots {
            let ext_dir = expand_env_vars(ext_root_str);
            if ext_dir.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&ext_dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            let name = path
                                .file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .to_lowercase();
                            if (name.contains("antigravity")
                                || name.starts_with("google.antigravity"))
                                && !installs.contains(&path)
                            {
                                installs.push(path);
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        collect_linux_installations(&mut installs, expand_env_vars);
    }

    let standard_end = installs.len();
    // Discover native CLI installations outside the fixed application folders.
    // Only inspect named executables; never recursively scan every PATH directory.
    for path in cli_files_in_dirs(&cli_search_dirs()) {
        if !is_already_contained(&installs, &path) {
            installs.push(path);
        }
    }
    installs
        .into_iter()
        .enumerate()
        .map(|(index, path)| {
            let source = if index < manual_count {
                DiscoverySource::Manual
            } else if index < standard_end {
                DiscoverySource::Standard
            } else {
                DiscoverySource::Path
            };
            (path, source)
        })
        .collect()
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
const LINUX_CANDIDATES: &[&str] = &[
    "/opt/antigravity",
    "/opt/Antigravity",
    "/opt/antigravity-ide",
    "/opt/Antigravity IDE",
    "/opt/antigravity-cli",
    "/opt/Antigravity CLI",
    "/usr/lib/antigravity",
    "/usr/lib/antigravity-ide",
    "/usr/lib/antigravity-cli",
    "/usr/share/antigravity",
    "/usr/share/antigravity-ide",
    "/usr/share/antigravity-cli",
    "~/.local/share/antigravity",
    "~/.local/share/antigravity-ide",
    "~/.local/share/antigravity-cli",
    "~/.config/Antigravity",
    "~/.config/Antigravity IDE",
    "~/.config/Antigravity CLI",
    "~/.gemini/antigravity",
    "~/.gemini/antigravity-ide",
    "~/.gemini/antigravity-cli",
    "~/.agy",
    "~/.antigravity-server",
    "~/.antigravity-server-insiders",
];

#[cfg(any(all(unix, not(target_os = "macos")), test))]
const LINUX_EXT_ROOTS: &[&str] = &[
    "~/.vscode/extensions",
    "~/.vscode-insiders/extensions",
    "~/.vscode-server/extensions",
    "~/.vscode-server-insiders/extensions",
    "~/.cursor/extensions",
    "~/.windsurf/extensions",
    "~/.vscodium/extensions",
];

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn collect_linux_installations(
    installs: &mut Vec<PathBuf>,
    mut expand: impl FnMut(&str) -> PathBuf,
) {
    for c in LINUX_CANDIDATES {
        let p = expand(c);
        if p.is_dir() && !installs.contains(&p) {
            installs.push(p);
        }
    }

    for ext_root_str in LINUX_EXT_ROOTS {
        let ext_dir = expand(ext_root_str);
        if ext_dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&ext_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        let name = path
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .to_lowercase();
                        if (name.contains("antigravity") || name.starts_with("google.antigravity"))
                            && !installs.contains(&path)
                        {
                            installs.push(path);
                        }
                    }
                }
            }
        }
    }
}

fn cli_search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<_> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    for home in crate::system::env::get_user_homes() {
        dirs.push(home.join(".local/bin"));
        dirs.push(home.join(".agy/bin"));
        dirs.push(home.join(".gemini/bin"));
        dirs.push(home.join(".gemini/antigravity-cli/bin"));
        dirs.push(home.join(".gemini/antigravity/bin"));
    }
    dirs
}

#[test]
fn cli_search_includes_ide_managed_installations() {
    let dirs = cli_search_dirs();
    for home in crate::system::env::get_user_homes() {
        assert!(dirs.contains(&home.join(".gemini/bin")));
    }
}

/// Only mutating commands call recovery. Read-only discovery/status never
/// resurrect files or finalize transactions.
pub fn recover_installations() -> Result<(), String> {
    recover_cli_in_dirs(&cli_search_dirs())?;
    // An interrupted write can temporarily hide a manually selected file.
    for path in super::install_paths::saved() {
        if !path.exists() && path.parent().is_some_and(Path::is_dir) {
            recover_targets_in_path(&path)?;
        }
    }
    for root in find_installations() {
        recover_targets_in_path(&root)?;
    }
    Ok(())
}

pub fn find_installation_targets(installs: &[PathBuf]) -> Vec<FoundTarget> {
    let mut seen = std::collections::HashSet::new();
    installs
        .iter()
        .flat_map(|root| find_targets_in_path(root))
        .filter(|target| {
            seen.insert(std::fs::canonicalize(&target.path).unwrap_or_else(|_| target.path.clone()))
        })
        .collect()
}

fn recover_cli_in_dirs(dirs: &[PathBuf]) -> Result<(), String> {
    let mut visited = std::collections::HashSet::new();
    for dir in dirs {
        // PATH is a list of optional search roots, including symlinked bin
        // directories. Resolve the root once; do not follow links recursively.
        let resolved = match std::fs::canonicalize(dir) {
            Ok(resolved) => resolved,
            Err(error) if unavailable_cli_search_root(&error) => continue,
            Err(error) => return Err(format!("Проверка каталога PATH {}: {error}", dir.display())),
        };
        if visited.insert(resolved.clone()) {
            recover_directory(&resolved, 0, 0, None, true)?;
        }
    }
    Ok(())
}

fn unavailable_cli_search_root(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::NotADirectory
            | std::io::ErrorKind::InvalidInput
            | std::io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{
            ERROR_BAD_NETPATH, ERROR_BAD_NET_NAME, ERROR_BAD_PATHNAME, ERROR_DEV_NOT_EXIST,
            ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_NAME, ERROR_NOT_READY,
        };
        if error.raw_os_error().is_some_and(|code| {
            matches!(
                code as u32,
                ERROR_INVALID_NAME
                    | ERROR_BAD_PATHNAME
                    | ERROR_FILENAME_EXCED_RANGE
                    | ERROR_NOT_READY
                    | ERROR_BAD_NETPATH
                    | ERROR_DEV_NOT_EXIST
                    | ERROR_BAD_NET_NAME
            )
        }) {
            return true;
        }
    }
    false
}

/// Restore claimed files before target discovery, including an explicit path
/// whose filename disappeared when the previous process was interrupted.
pub fn recover_targets_in_path(root: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    if let Some(app) = crate::system::macos_app::bundle(root).filter(|app| *app != root) {
        recover_bundle_transactions(app, root)?;
    }
    match std::fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_symlink() => Ok(()),
        Ok(metadata) if metadata.is_dir() => recover_directory(root, 0, 8, None, false),
        Ok(_) => recover_explicit_file(root),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => recover_explicit_file(root),
        Err(error) => Err(format!("{}: {error}", root.display())),
    }
}

#[cfg(target_os = "macos")]
fn recover_bundle_transactions(app: &Path, root: &Path) -> Result<(), String> {
    use crate::system::macos_app;
    let directory = macos_app::transactions(app);
    if !macos_app::transaction_directory_exists(&directory)? {
        return Ok(());
    }
    let root = std::fs::canonicalize(root)
        .or_else(|_| macos_app::resolved_file(root))
        .map_err(|error| error.to_string())?;
    for entry in std::fs::read_dir(directory).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry
            .file_type()
            .map_err(|error| error.to_string())?
            .is_dir()
        {
            continue;
        }
        let dir = entry.path();
        let marker = dir.join("PENDING");
        let captured = dir.join("captured");
        if dir.join("COMMITTED").exists() || !regular_file(&marker) || !regular_file(&captured) {
            continue;
        }
        let marker = std::fs::read(marker).map_err(|error| error.to_string())?;
        let Some(path) =
            macos_app::pending_target(app, &marker).filter(|path| path.starts_with(&root))
        else {
            continue;
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(&format!(".{name}.ag-transaction-"))
            && recovery_kind(&name, &captured).is_some()
        {
            crate::system::fs_utils::recover_pending(&path)?;
        }
    }
    Ok(())
}

fn recover_explicit_file(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or("Нет имени восстанавливаемого файла")?;
    recover_directory(parent, 0, 0, Some(name), false)
}

fn recovery_kind(name: &str, captured: &Path) -> Option<TargetKind> {
    if native_cli(captured, name) {
        Some(TargetKind::AgyCli)
    } else if name.starts_with("language_server")
        && (name.ends_with(".exe") || !name.contains('.'))
        && native_executable(captured)
    {
        Some(TargetKind::LanguageServer)
    } else if matches!(name, "main.js" | "extension.js") {
        Some(TargetKind::IdeMainJs)
    } else if matches!(name, "app.asar" | "app1.asar") {
        Some(TargetKind::IdeAsar)
    } else {
        None
    }
}

fn recover_directory(
    directory: &Path,
    depth: usize,
    max_depth: usize,
    only_name: Option<&std::ffi::OsStr>,
    cli_only: bool,
) -> Result<(), String> {
    if std::fs::symlink_metadata(directory).is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    if !cli_only && crate::system::macos_app::bundle(directory) == Some(directory) {
        recover_bundle_transactions(directory, directory)?;
    }
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        // PATH may contain a file (e.g. dotnet.exe) or a path beneath one.
        // Skip invalid CLI search roots without hiding other recovery failures.
        Err(error) if cli_only && unavailable_cli_search_root(&error) => return Ok(()),
        Err(error) => return Err(format!("{}: {error}", directory.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry
            .file_type()
            .map_err(|error| error.to_string())?
            .is_dir()
        {
            continue;
        }
        let name_os = entry.file_name();
        let dir_name = name_os.to_string_lossy();
        let path = entry.path();
        if dir_name.starts_with('.') && dir_name.contains(".ag-transaction-") {
            if std::fs::symlink_metadata(path.join("COMMITTED")).is_ok() {
                continue;
            }
            let marker = path.join("PENDING");
            if !regular_file(&marker) {
                continue;
            }
            let Ok(name) = std::fs::read_to_string(&marker) else {
                continue;
            };
            if name.is_empty()
                || name.contains(['/', '\\', '\0', ':'])
                || !matches!(
                    Path::new(&name).components().next(),
                    Some(std::path::Component::Normal(_))
                )
                || !dir_name.starts_with(&format!(".{name}.ag-transaction-"))
                || only_name.is_some_and(|selected| selected != std::ffi::OsStr::new(&name))
            {
                continue;
            }
            let captured = path.join("captured");
            if !regular_file(&captured) {
                continue;
            }
            let kind = recovery_kind(&name, &captured);
            if kind.is_none() || (cli_only && kind != Some(TargetKind::AgyCli)) {
                continue;
            }
            crate::system::fs_utils::recover_pending(&directory.join(name))?;
        } else if depth < max_depth
            && !matches!(
                dir_name.as_ref(),
                "node_modules"
                    | ".git"
                    | "Cache"
                    | "Code Cache"
                    | "GPUCache"
                    | "Session Storage"
                    | "IndexedDB"
                    | "Local Storage"
                    | "blob_storage"
                    | "Network"
                    | "Crashpad"
                    | "logs"
            )
            && !dir_name.ends_with(".ag-backups")
        {
            recover_directory(&path, depth + 1, max_depth, only_name, cli_only)?;
        }
    }
    Ok(())
}

fn cli_files_in_dirs(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in dirs {
        for name in CLI_NAMES {
            // Resolve PATH launchers to their real file, never patch the link itself.
            let Ok(path) = std::fs::canonicalize(dir.join(name)) else {
                continue;
            };
            let target_name = path.file_name().unwrap_or_default().to_string_lossy();
            if native_cli(&path, &target_name) && !files.contains(&path) {
                files.push(path);
            }
        }
    }
    files
}

/// Distinct canonical `AgyCli` paths present in `targets`.
#[allow(dead_code)]
pub fn cli_paths_in_targets(targets: &[FoundTarget]) -> Vec<PathBuf> {
    let mut unique: Vec<PathBuf> = Vec::new();
    for target in targets {
        if target.kind != TargetKind::AgyCli {
            continue;
        }
        let canonical =
            std::fs::canonicalize(&target.path).unwrap_or_else(|_| target.path.clone());
        if !unique
            .iter()
            .any(|existing| same_target_path(existing, &canonical))
        {
            unique.push(canonical);
        }
    }
    unique
}

/// Distinct canonical `AgyCli` binaries discoverable on `PATH`.
#[allow(dead_code)]
pub fn cli_paths_in_path() -> Vec<PathBuf> {
    let dirs: Vec<_> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    cli_paths_in_dirs(&dirs)
}

#[allow(dead_code)]
fn cli_paths_in_dirs(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut unique: Vec<PathBuf> = Vec::new();
    for path in cli_files_in_dirs(dirs) {
        if !unique
            .iter()
            .any(|existing| same_target_path(existing, &path))
        {
            unique.push(path);
        }
    }
    unique
}

/// Returns all distinct canonical `AgyCli` paths in `targets` when more than
/// one copy exists, or an empty vector otherwise.
#[allow(dead_code)]
pub fn duplicate_cli_targets(targets: &[FoundTarget]) -> Vec<PathBuf> {
    let unique = cli_paths_in_targets(targets);
    if unique.len() > 1 {
        unique
    } else {
        Vec::new()
    }
}

/// Returns all distinct canonical `AgyCli` binaries in `PATH` when more than
/// one copy exists, or an empty vector otherwise.
#[allow(dead_code)]
pub fn duplicate_cli_in_path() -> Vec<PathBuf> {
    let unique = cli_paths_in_path();
    if unique.len() > 1 {
        unique
    } else {
        Vec::new()
    }
}

fn native_executable(path: &Path) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 4];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && (magic.starts_with(b"MZ")
            || magic == *b"\x7fELF"
            || matches!(
                magic,
                [0xcf, 0xfa, 0xed, 0xfe]
                    | [0xfe, 0xed, 0xfa, 0xcf]
                    | [0xca, 0xfe, 0xba, 0xbe]
                    | [0xbe, 0xba, 0xfe, 0xca]
            ))
}

fn regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

fn regular_file_under(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let mut candidate = root.to_path_buf();
    for component in relative.components() {
        candidate.push(component);
        if !std::fs::symlink_metadata(&candidate)
            .is_ok_and(|metadata| !metadata.file_type().is_symlink())
        {
            return false;
        }
    }
    regular_file(path)
}

pub(super) fn native_cli(path: &Path, name: &str) -> bool {
    if !is_agy_cli_name(name) || !regular_file(path) || !native_executable(path) {
        return false;
    }
    // The IDE's Electron executable has the same official name. Go build-info
    // distinguishes the native CLI without depending on a particular patch profile.
    // Read only headers and small data ranges, not an entire 180+ MB executable.
    use object::{Object, ObjectSection, ReadRef};
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let cache = object::read::ReadCache::new(file);
    let Ok(binary) = object::File::parse(&cache) else {
        return false;
    };
    binary.sections().any(|section| {
        if !matches!(
            section.name(),
            Ok(".go.buildinfo" | "__go_buildinfo" | ".data")
        ) {
            return false;
        }
        let Some((offset, size)) = section.file_range() else {
            return false;
        };
        let Ok(bytes) = (&cache).read_bytes_at(offset, size.min(64 * 1024)) else {
            return false;
        };
        (0..bytes.len().saturating_sub(31)).step_by(16).any(|at| {
            bytes[at..].starts_with(b"\xff Go buildinf:")
                && matches!(bytes[at + 14], 4 | 8)
                && bytes[at + 15] & !3 == 0
        })
    })
}

pub fn find_targets_in_path(root: &Path) -> Vec<FoundTarget> {
    let mut targets = Vec::new();

    if std::fs::symlink_metadata(root).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return targets;
    }

    if root.is_file() {
        if !regular_file(root) || super::install_paths::is_self_binary(root) {
            return targets;
        }
        let name = root
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let lower = name.to_ascii_lowercase();
        let cli_artifact = lower == "agy"
            || lower.starts_with("agy.")
            || lower.starts_with("agy-")
            || lower == "antigravity"
            || lower.starts_with("antigravity.");
        if [".bak", ".backup", ".old", ".orig"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
            || (cli_artifact && !is_agy_cli_name(&name))
        {
            return targets;
        }
        let kind = if name.ends_with(".asar") {
            TargetKind::IdeAsar
        } else if name.ends_with(".js") {
            TargetKind::IdeMainJs
        } else if is_agy_cli_name(&name) {
            if !native_cli(root, &name) {
                return targets;
            }
            TargetKind::AgyCli
        } else if lower.starts_with("language_server")
            && (lower.ends_with(".exe") || !lower.contains('.'))
        {
            TargetKind::LanguageServer
        } else {
            return targets;
        };
        targets.push(FoundTarget {
            path: root.to_path_buf(),
            kind,
            name,
        });
        return targets;
    }

    let bin_names = [
        "language_server_windows_x64.exe",
        "language_server_windows_arm64.exe",
        "language_server.exe",
        "language_server_darwin_arm64",
        "language_server_darwin_x64",
        "language_server_linux_x64",
        "language_server_linux_arm64",
        "language_server_linux_amd64",
        "language_server",
        "agy.exe",
        "agy",
        "antigravity-cli.exe",
        "antigravity-cli",
        "antigravity.exe",
        "antigravity",
    ];

    let sub_paths = [
        PathBuf::from(""),
        PathBuf::from("bin"),
        PathBuf::from("resources"),
        PathBuf::from("resources").join("bin"),
        PathBuf::from("resources").join("app"),
        PathBuf::from("resources").join("app").join("bin"),
        PathBuf::from("resources")
            .join("app")
            .join("extensions")
            .join("antigravity")
            .join("bin"),
        PathBuf::from("resources")
            .join("app.asar.unpacked")
            .join("bin"),
        PathBuf::from("resources")
            .join("app.asar.unpacked")
            .join("extensions")
            .join("antigravity")
            .join("bin"),
        PathBuf::from("Contents").join("Resources"),
        PathBuf::from("Contents").join("Resources").join("bin"),
        PathBuf::from("Contents").join("Resources").join("app"),
        PathBuf::from("Contents")
            .join("Resources")
            .join("app")
            .join("bin"),
        PathBuf::from("Contents")
            .join("Resources")
            .join("app")
            .join("extensions")
            .join("antigravity")
            .join("bin"),
        PathBuf::from("Contents")
            .join("Resources")
            .join("app.asar.unpacked")
            .join("bin"),
        PathBuf::from("Contents")
            .join("Resources")
            .join("app.asar.unpacked")
            .join("extensions")
            .join("antigravity")
            .join("bin"),
        PathBuf::from("Contents").join("MacOS"),
    ];

    for sp in &sub_paths {
        let dir = root.join(sp);
        if !dir.exists() {
            continue;
        }

        for &bn in &bin_names {
            let p = dir.join(bn);
            let is_cli = is_agy_cli_name(bn);
            if regular_file_under(root, &p) && (!is_cli || native_cli(&p, bn)) {
                let kind = if is_cli {
                    TargetKind::AgyCli
                } else {
                    TargetKind::LanguageServer
                };
                if !targets
                    .iter()
                    .any(|t: &FoundTarget| same_target_path(&t.path, &p))
                {
                    targets.push(FoundTarget {
                        path: p,
                        kind,
                        name: bn.to_string(),
                    });
                }
            }
        }
    }

    let js_rel_candidates = [
        PathBuf::from("resources")
            .join("app")
            .join("out")
            .join("vs")
            .join("code")
            .join("electron-main")
            .join("main.js"),
        PathBuf::from("Contents")
            .join("Resources")
            .join("app")
            .join("out")
            .join("vs")
            .join("code")
            .join("electron-main")
            .join("main.js"),
        PathBuf::from("resources")
            .join("app")
            .join("out")
            .join("main.js"),
        PathBuf::from("Contents")
            .join("Resources")
            .join("app")
            .join("out")
            .join("main.js"),
        PathBuf::from("out")
            .join("vs")
            .join("code")
            .join("electron-main")
            .join("main.js"),
        PathBuf::from("dist").join("extension.js"),
        PathBuf::from("out").join("extension.js"),
        PathBuf::from("extension.js"),
    ];

    for rel in &js_rel_candidates {
        let p = root.join(rel);
        if p.is_file()
            && !targets
                .iter()
                .any(|t: &FoundTarget| same_target_path(&t.path, &p))
        {
            targets.push(FoundTarget {
                path: p,
                kind: TargetKind::IdeMainJs,
                name: "main.js (IDE)".to_string(),
            });
        }
    }

    if let Some(asar) = find_asar_in_path(root) {
        // The separate Antigravity app also ships resources/app.asar without IDE
        // main-process code. Skip verified non-IDE archives while keeping
        // unreadable/damaged archives visible for diagnostics.
        if crate::core::asar::has_ide_entry(&asar) != Some(false)
            && !targets
                .iter()
                .any(|t: &FoundTarget| same_target_path(&t.path, &asar))
        {
            let name = asar
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            targets.push(FoundTarget {
                path: asar,
                kind: TargetKind::IdeAsar,
                name: format!("{} (IDE)", name),
            });
        }
    }

    // Walk fallback for any unconventional subfolder
    walk_targets(root, 0, 8, &mut targets);

    targets
}

fn walk_targets(dir: &Path, depth: usize, max_depth: usize, targets: &mut Vec<FoundTarget>) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };

        let file_name_os = entry.file_name();
        let file_name = file_name_os.to_string_lossy();

        if file_type.is_dir() {
            if matches!(
                file_name.as_ref(),
                "node_modules"
                    | ".git"
                    | "Cache"
                    | "Code Cache"
                    | "GPUCache"
                    | "Session Storage"
                    | "IndexedDB"
                    | "Local Storage"
                    | "blob_storage"
                    | "Network"
                    | "Crashpad"
                    | "logs"
                    | "dist"
                    | "obj"
                    // Electron/VS Code user data: caches, editor history and
                    // per-workspace state grow with use and hold no executables.
                    | "CachedData"
                    | "CachedExtensionVSIXs"
                    | "CachedProfilesData"
                    | "History"
                    | "workspaceStorage"
                    | "Service Worker"
                    | "WebStorage"
                    | "Partitions"
                    | "Shared Dictionary"
                    | "ShaderCache"
                    | "GrShaderCache"
                    | "GPUPersistentCache"
                    | "DawnCache"
                    | "DawnGraphiteCache"
                    | "DawnWebGPUCache"
                    // Antigravity agent data in ~/.gemini/antigravity.
                    | "brain"
                    | "conversations"
                    | "annotations"
                    | "scratch"
                    | "crashes"
                    | "persistent_terminals"
            ) || file_name.ends_with(".ag-backups")
            {
                continue;
            }
            walk_targets(&entry.path(), depth + 1, max_depth, targets);
        } else if file_type.is_file() {
            let is_ls = (file_name.starts_with("language_server")
                && (file_name.ends_with(".exe") || !file_name.contains('.')))
                && !file_name.ends_with(".bak");
            let is_agy = native_cli(&entry.path(), &file_name);

            if is_ls || is_agy {
                let kind = if is_agy {
                    TargetKind::AgyCli
                } else {
                    TargetKind::LanguageServer
                };
                let path = entry.path();
                if !targets.iter().any(|t| same_target_path(&t.path, &path)) {
                    targets.push(FoundTarget {
                        path,
                        kind,
                        name: file_name.to_string(),
                    });
                }
            } else if file_name == "main.js" {
                let path = entry.path();
                let path_str = path.to_string_lossy();
                if (path_str.contains("electron-main")
                    || path_str.ends_with(r"out\main.js")
                    || path_str.ends_with("out/main.js"))
                    && !targets.iter().any(|t| same_target_path(&t.path, &path))
                {
                    targets.push(FoundTarget {
                        path,
                        kind: TargetKind::IdeMainJs,
                        name: "main.js (IDE)".to_string(),
                    });
                }
            }
        }
    }
}

fn update_component_state(current: &mut Option<BinaryState>, new_state: BinaryState) {
    *current = Some(match *current {
        None => new_state,
        Some(old) if old == new_state => old,
        Some(BinaryState::Unknown) => BinaryState::Unknown,
        Some(_) if new_state == BinaryState::Unknown => BinaryState::Unknown,
        Some(_) => BinaryState::PartiallyPatched,
    });
}

#[cfg(test)]
mod detection_tests {
    use super::*;

    #[test]
    fn walk_skips_user_data_trees_but_finds_unconventional_install_folders() {
        let root = tempfile::tempdir().unwrap();
        let wanted = root
            .path()
            .join("custom/layout/resources/app/extensions/antigravity/bin");
        std::fs::create_dir_all(&wanted).unwrap();
        std::fs::write(wanted.join("language_server_windows_x64.exe"), b"x").unwrap();
        for skipped in [
            "brain/123/bin",
            "User/History/abc",
            "User/workspaceStorage/hash",
            "CachedData/1.0",
            "language_server.exe.ag-backups",
        ] {
            let dir = root.path().join(skipped);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("language_server_windows_x64.exe"), b"x").unwrap();
        }
        let mut targets = Vec::new();
        walk_targets(root.path(), 0, 8, &mut targets);
        assert_eq!(
            targets.len(),
            1,
            "{:?}",
            targets.iter().map(|t| &t.path).collect::<Vec<_>>()
        );
        assert!(targets[0].path.starts_with(&wanted));
    }

    fn pending_fixture(path: &Path, bytes: &[u8]) -> PathBuf {
        let name = path.file_name().unwrap().to_string_lossy();
        let transaction = path
            .parent()
            .unwrap()
            .join(format!(".{name}.ag-transaction-fixture"));
        std::fs::create_dir_all(&transaction).unwrap();
        std::fs::write(transaction.join("PENDING"), name.as_bytes()).unwrap();
        std::fs::write(transaction.join("captured"), bytes).unwrap();
        transaction
    }

    #[test]
    fn interrupted_cli_is_recovered_before_directory_and_explicit_file_discovery() {
        for explicit in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("antigravity");
            let original = cli_fixture(true, false);
            pending_fixture(&path, &original);
            assert!(find_targets_in_path(root.path()).is_empty());
            assert!(!path.exists()); // Read-only discovery must not repair files.
            recover_targets_in_path(if explicit { &path } else { root.path() }).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), original);
            let targets = find_targets_in_path(root.path());
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].kind, TargetKind::AgyCli);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn interrupted_bundle_file_is_discovered_from_the_external_transaction() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("Antigravity.app");
        let path = app.join("Contents/Resources/bin/agy");
        let original = cli_fixture(true, false);
        let source = pending_fixture(&path, &original);
        let external = crate::system::macos_app::transactions(&app);
        std::fs::create_dir(&external).unwrap();
        let stage = external.join(source.file_name().unwrap());
        std::fs::rename(&source, &stage).unwrap();
        std::fs::write(stage.join("PENDING"), b"Contents/Resources/bin/agy").unwrap();
        assert!(find_targets_in_path(&app).is_empty());
        recover_targets_in_path(&app).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(find_targets_in_path(&app).len(), 1);
    }

    #[test]
    fn path_recovery_restores_only_named_native_cli_and_preserves_new_versions() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("agy.exe");
        let original = cli_fixture(true, false);
        let transaction = pending_fixture(&path, &original);
        let js = root.path().join("main.js");
        pending_fixture(&js, b"// unrelated PATH entry");
        assert!(cli_files_in_dirs(&[root.path().into()]).is_empty());
        recover_cli_in_dirs(&[root.path().into()]).unwrap();
        assert_eq!(
            cli_files_in_dirs(&[root.path().into()]),
            vec![std::fs::canonicalize(&path).unwrap()]
        );
        assert!(!js.exists());
        std::fs::remove_file(transaction.join("COMMITTED")).unwrap();
        std::fs::write(&path, b"new version").unwrap();
        recover_cli_in_dirs(&[root.path().into()]).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new version");
        std::fs::remove_file(&path).unwrap();
        recover_cli_in_dirs(&[root.path().into()]).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn path_recovery_skips_files_and_invalid_directories_and_still_recovers_cli() {
        let root = tempfile::tempdir().unwrap();
        let dotnet = root
            .path()
            .join("Program Files")
            .join("dotnet")
            .join("dotnet.exe");
        std::fs::create_dir_all(dotnet.parent().unwrap()).unwrap();
        let unrelated = b"unrelated executable must stay unchanged";
        std::fs::write(&dotnet, unrelated).unwrap();
        let cli_dir = root.path().join("valid CLI directory");
        std::fs::create_dir(&cli_dir).unwrap();
        let cli = cli_dir.join("agy.exe");
        let original = cli_fixture(true, false);
        pending_fixture(&cli, &original);

        let search_dirs = vec![
            dotnet.clone(),
            dotnet.join("not-a-directory"),
            root.path().join("missing directory"),
            cli_dir.clone(),
        ];
        recover_cli_in_dirs(&search_dirs).unwrap();
        assert_eq!(std::fs::read(&dotnet).unwrap(), unrelated);
        assert_eq!(std::fs::read(&cli).unwrap(), original);
        assert_eq!(
            cli_files_in_dirs(&search_dirs),
            vec![std::fs::canonicalize(cli).unwrap()]
        );
    }

    #[cfg(windows)]
    #[test]
    fn malformed_path_entries_do_not_block_recovery_in_a_later_valid_directory() {
        let root = tempfile::tempdir().unwrap();
        let cli_dir = root.path().join("CLI с пробелами");
        std::fs::create_dir(&cli_dir).unwrap();
        let cli = cli_dir.join("agy.exe");
        let original = cli_fixture(true, false);
        pending_fixture(&cli, &original);
        let malformed = root.path().join("bad<path>");
        recover_cli_in_dirs(&[
            malformed.clone(),
            root.path().join("x".repeat(300)),
            cli_dir,
        ])
        .unwrap();
        assert_eq!(std::fs::read(cli).unwrap(), original);
        // A user-selected invalid target remains an error; this tolerance is
        // limited to optional search roots, not writes or rollback failures.
        assert!(recover_targets_in_path(&malformed).is_err());
    }

    #[test]
    fn search_root_tolerance_skips_permission_and_disconnected_drives_without_hiding_corruption() {
        assert!(unavailable_cli_search_root(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        #[cfg(windows)]
        for code in [21i32, 53, 55, 67] {
            assert!(
                unavailable_cli_search_root(&std::io::Error::from_raw_os_error(code)),
                "Windows OS error {code} should be skipped as an unavailable PATH root"
            );
        }
        for kind in [std::io::ErrorKind::InvalidData, std::io::ErrorKind::Other] {
            assert!(
                !unavailable_cli_search_root(&std::io::Error::from(kind)),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn explicit_file_discovery_rejects_unrelated_executables_and_accepts_language_server() {
        let root = tempfile::tempdir().unwrap();
        for rejected in [
            "notepad.exe",
            "antigravity-bypass-windows.exe",
            "random_tool",
            "notes.txt",
            "language_server.txt",
        ] {
            let path = root.path().join(rejected);
            std::fs::write(&path, b"MZ00").unwrap();
            assert!(
                find_targets_in_path(&path).is_empty(),
                "unrelated file {rejected} must not be classified as LanguageServer"
            );
        }
        for accepted in [
            "language_server_windows_x64.exe",
            "language_server.exe",
            "language_server_linux_x64",
            "language_server",
        ] {
            let path = root.path().join(accepted);
            std::fs::write(&path, b"MZ00").unwrap();
            let targets = find_targets_in_path(&path);
            assert_eq!(targets.len(), 1, "{accepted}");
            assert_eq!(targets[0].kind, TargetKind::LanguageServer, "{accepted}");
        }
    }

    #[test]
    fn duplicate_cli_detection_finds_multiple_distinct_copies_in_dirs() {
        let root = tempfile::tempdir().unwrap();
        let dir_a = root.path().join("bin_a");
        let dir_b = root.path().join("bin_b");
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::create_dir(&dir_b).unwrap();
        let cli_a = dir_a.join("agy.exe");
        let cli_b = dir_b.join("agy.exe");
        std::fs::write(&cli_a, cli_fixture(true, false)).unwrap();
        std::fs::write(&cli_b, cli_fixture(true, false)).unwrap();

        // Same directory listed twice is deduplicated to 1 path.
        assert_eq!(cli_paths_in_dirs(&[dir_a.clone(), dir_a.clone()]).len(), 1);
        // Two distinct copies in separate PATH directories are both reported.
        assert_eq!(cli_paths_in_dirs(&[dir_a, dir_b]).len(), 2);

        let targets = vec![
            FoundTarget {
                path: cli_a.clone(),
                kind: TargetKind::AgyCli,
                name: "agy.exe".into(),
            },
            FoundTarget {
                path: cli_a,
                kind: TargetKind::AgyCli,
                name: "agy.exe".into(),
            },
        ];
        assert!(duplicate_cli_targets(&targets).is_empty());
        let mut with_second = targets;
        with_second.push(FoundTarget {
            path: cli_b,
            kind: TargetKind::AgyCli,
            name: "agy.exe".into(),
        });
        assert_eq!(duplicate_cli_targets(&with_second).len(), 2);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn interrupted_cli_is_recovered_through_a_linked_path_directory() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real bin");
        std::fs::create_dir(&real).unwrap();
        let link = root.path().join("linked bin");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(windows)]
        {
            let output = crate::system::powershell::command().unwrap()
                .args(["-NoProfile", "-NonInteractive", "-Command", "New-Item -ItemType Junction -Path $env:ABR_TEST_PATH_LINK -Target $env:ABR_TEST_PATH_REAL -ErrorAction Stop | Out-Null"])
                .env("ABR_TEST_PATH_LINK", &link).env("ABR_TEST_PATH_REAL", &real).output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let cli = real.join("agy");
        let original = cli_fixture(true, false);
        pending_fixture(&cli, &original);
        recover_cli_in_dirs(&[link.clone()]).unwrap();
        assert_eq!(std::fs::read(&cli).unwrap(), original);
        assert_eq!(
            cli_files_in_dirs(&[link.clone()]),
            vec![std::fs::canonicalize(cli).unwrap()]
        );
        #[cfg(unix)]
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            assert_ne!(
                std::fs::symlink_metadata(&link).unwrap().file_attributes() & 0x400,
                0
            );
        }
        assert_eq!(
            std::fs::canonicalize(link).unwrap(),
            std::fs::canonicalize(real).unwrap()
        );
    }

    #[test]
    fn interrupted_ide_patch_is_discovered_and_exactly_rolled_back() {
        use crate::core::patcher::{patch_target, restore_target, PatchOutcome};
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("out");
        std::fs::create_dir(&folder).unwrap();
        let path = folder.join("main.js");
        let original = b"x.resetIsTierGCPTos(),x.isGoogleInternal;";
        std::fs::write(&path, original).unwrap();
        let target = find_targets_in_path(root.path()).pop().unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(1));
        let patched = std::fs::read(&path).unwrap();
        pending_fixture(&path, &patched);
        std::fs::remove_file(&path).unwrap();
        assert!(find_targets_in_path(root.path()).is_empty());
        recover_targets_in_path(root.path()).unwrap();
        let target = find_targets_in_path(root.path()).pop().unwrap();
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[test]
    fn recovery_rejects_traversal_and_wrong_transaction_markers() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("antigravity");
        let transaction = pending_fixture(&path, &cli_fixture(true, false));
        for marker in ["../antigravity", "unrelated.exe", "antigravity/extra"] {
            std::fs::write(transaction.join("PENDING"), marker).unwrap();
            recover_targets_in_path(root.path()).unwrap();
            assert!(!path.exists());
        }
    }

    #[test]
    fn uppercase_cli_is_found_once_and_gui_of_same_name_is_excluded() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Antigravity.exe");
        std::fs::write(&path, cli_fixture(true, false)).unwrap();
        assert_eq!(find_targets_in_path(&path).len(), 1);
        let targets = find_targets_in_path(root.path());
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].kind, TargetKind::AgyCli);
        std::fs::write(&path, cli_fixture(false, false)).unwrap();
        assert!(find_targets_in_path(&path).is_empty());
        assert!(find_targets_in_path(root.path()).is_empty());
    }

    fn cli_fixture(go: bool, in_text: bool) -> Vec<u8> {
        let mut data = vec![0u8; 1024];
        data[..2].copy_from_slice(b"MZ");
        data[60..64].copy_from_slice(&128u32.to_le_bytes());
        data[128..132].copy_from_slice(b"PE\0\0");
        for (offset, value) in [(132, 0x8664u16), (134, 1), (148, 240), (152, 0x20b)] {
            data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        data[392..400].copy_from_slice(if in_text {
            b".text\0\0\0"
        } else {
            b".data\0\0\0"
        });
        for (offset, value) in [(400, 512u32), (404, 0x1000), (408, 512), (412, 512)] {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        if go {
            data[512..526].copy_from_slice(b"\xff Go buildinf:");
            data[526] = 8;
            data[527] = 2;
        }
        data
    }
    #[test]
    fn installed_ide_with_missing_resources_is_not_absent() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("Antigravity IDE.exe"), b"MZ00").unwrap();
        let roots = vec![root.path().to_path_buf()];
        let status = status_for_installations(&roots);
        assert_eq!(status.ide_installations, roots);
        assert_eq!(status.incomplete_ide_installations, roots);
        assert!(!status.ide_cli_available);
        let app = root.path().join("resources/app");
        std::fs::create_dir_all(app.join("out")).unwrap();
        std::fs::write(app.join("package.json"), b"{}").unwrap();
        std::fs::write(app.join("out/main.js"), b"// unknown UI version").unwrap();
        std::fs::write(app.join("out/cli.js"), b"// IDE launcher").unwrap();
        let status = status_for_installations(&roots);
        assert!(status.incomplete_ide_installations.is_empty());
        assert!(status.ide_cli_available);
        assert_eq!(status.ide_status, Some(BinaryState::Unknown));
    }
    #[test]
    fn app_archive_without_ide_code_does_not_set_ide_status() {
        fn archive(dir: &str) -> Vec<u8> {
            let js = b"// main process";
            let header = serde_json::to_vec(&serde_json::json!({"files": {dir: {"files": {
                "main.js": {"size": js.len(), "offset": "0"}}}}}))
            .unwrap();
            let header_size = 8 + (header.len() + 3) / 4 * 4;
            let mut data = Vec::new();
            for value in [
                4,
                header_size as u32,
                (header_size - 4) as u32,
                header.len() as u32,
            ] {
                data.extend(value.to_le_bytes());
            }
            data.extend(header);
            data.resize(8 + header_size, 0);
            data.extend(js);
            data
        }
        let root = tempfile::tempdir().unwrap();
        let roots = vec![root.path().to_path_buf()];
        let asar = root.path().join("resources/app.asar");
        std::fs::create_dir_all(asar.parent().unwrap()).unwrap();

        // The separate Antigravity app: Electron code under dist/.
        std::fs::write(&asar, archive("dist")).unwrap();
        let status = status_for_installations(&roots);
        assert_eq!(status.ide_status, None);
        assert!(status.ide_installations.is_empty());

        // An IDE archive with an unrecognised main.js still needs a check.
        std::fs::write(&asar, archive("out")).unwrap();
        assert_eq!(
            status_for_installations(&roots).ide_status,
            Some(BinaryState::Unknown)
        );

        // An unreadable archive is not silently dropped either.
        std::fs::write(&asar, b"not an archive").unwrap();
        assert_eq!(
            status_for_installations(&roots).ide_status,
            Some(BinaryState::Unknown)
        );
    }
    #[test]
    fn cli_scripts_and_backups_are_not_binary_patch_targets() {
        let root = tempfile::tempdir().unwrap();
        for name in ["agy", "agy-helper.js", "agy-x64.exe.bak"] {
            std::fs::write(root.path().join(name), b"#!/bin/sh\necho launcher").unwrap();
        }
        std::fs::write(root.path().join("agy-x64.exe"), cli_fixture(true, false)).unwrap();
        let targets = find_targets_in_path(root.path());
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].kind, TargetKind::AgyCli);
        assert_eq!(targets[0].name, "agy-x64.exe");
    }

    #[test]
    fn official_cli_is_found_consistently_as_file_directory_and_path_entry() {
        let root = tempfile::tempdir().unwrap();
        for name in CLI_NAMES {
            let dir = root.path().join(name.replace('.', "_"));
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join(name);
            std::fs::write(&path, cli_fixture(true, false)).unwrap();
            let targets = find_targets_in_path(&path);
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].kind, TargetKind::AgyCli);
            assert_eq!(targets[0].path, path);
            let directory_targets = find_targets_in_path(&dir);
            assert_eq!(directory_targets.len(), 1);
            assert_eq!(directory_targets[0].kind, targets[0].kind);
            assert_eq!(directory_targets[0].path, path);
            assert_eq!(
                cli_files_in_dirs(&[dir]),
                vec![std::fs::canonicalize(&path).unwrap()]
            );
        }
    }

    #[test]
    fn recursive_cli_discovery_excludes_gui_wrappers_backups_and_fake_markers() {
        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join("custom/deep/install");
        std::fs::create_dir_all(&nested).unwrap();
        let cli = nested.join("antigravity");
        std::fs::write(&cli, cli_fixture(true, false)).unwrap();
        for (name, contents) in [
            ("Antigravity.exe", cli_fixture(false, false)),
            ("agy-x64.exe", cli_fixture(true, true)),
            ("agy-desktop-rtc", cli_fixture(true, false)),
            ("agy-desktop-rtc.exe", cli_fixture(true, false)),
            ("agy-helper", cli_fixture(true, false)),
            ("agy-helper.js", cli_fixture(true, false)),
            ("agy-x64.exe.bak", cli_fixture(true, false)),
            ("antigravity.exe.old", cli_fixture(true, false)),
            ("agy", b"#!/bin/sh\necho launcher".to_vec()),
            ("agy.cmd", b"@echo off".to_vec()),
            ("antigravity.ps1", b"Write-Output launcher".to_vec()),
        ] {
            let path = nested.join(name);
            std::fs::write(&path, contents).unwrap();
            assert!(find_targets_in_path(&path).is_empty(), "{name}");
        }
        let targets = find_targets_in_path(root.path());
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].path, cli);
        assert_eq!(targets[0].kind, TargetKind::AgyCli);
        assert_eq!(
            cli_files_in_dirs(&[nested]),
            vec![std::fs::canonicalize(cli).unwrap()]
        );
    }

    #[test]
    fn cli_name_matcher_skips_desktop_helpers_and_keeps_cli_variants() {
        for accepted in [
            "agy",
            "agy.exe",
            "antigravity",
            "antigravity.exe",
            "antigravity-cli",
            "antigravity-cli.exe",
            "agy-x64.exe",
            "agy-arm64",
            "agy-darwin-arm64",
            "agy-windows-x64.exe",
            "agy-linux-amd64",
            "agy-1.5.18",
            "antigravity-cli-arm64",
        ] {
            assert!(is_agy_cli_name(accepted), "should accept {accepted}");
        }
        for rejected in [
            "agy-desktop-rtc",
            "agy-desktop-rtc.exe",
            "agy-helper",
            "agy-updater",
            "agy-mcp",
            "agy-desktop-rtc.bak",
            "agy-x64.exe.bak",
            "agy-x64.js",
            "antigravity-cli-helper",
        ] {
            assert!(!is_agy_cli_name(rejected), "should reject {rejected}");
        }
    }

    fn assert_official_fixture_discovery(variable: &str) {
        let path = PathBuf::from(std::env::var_os(variable).expect("official fixture path"));
        let directory = path.parent().unwrap();
        let explicit = find_targets_in_path(&path);
        assert_eq!(explicit.len(), 1);
        assert_eq!(explicit[0].kind, TargetKind::AgyCli);
        let discovered = find_targets_in_path(directory);
        assert!(discovered
            .iter()
            .any(|target| { target.path == path && target.kind == TargetKind::AgyCli }));
        assert!(cli_files_in_dirs(&[directory.to_path_buf()])
            .contains(&std::fs::canonicalize(&path).unwrap()));
    }

    #[test]
    #[ignore = "set AGY_ARM64_FIXTURE to a pinned official CLI binary"]
    fn official_arm64_cli_fixture_discovery_works_for_file_directory_and_path() {
        assert_official_fixture_discovery("AGY_ARM64_FIXTURE");
    }

    #[test]
    #[ignore = "set AGY_X64_FIXTURE to a pinned official CLI binary"]
    fn official_x64_cli_fixture_discovery_works_for_file_directory_and_path() {
        assert_official_fixture_discovery("AGY_X64_FIXTURE");
    }

    #[test]
    fn linux_discovery_finds_wsl_and_remote_ssh_servers_and_extensions() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");

        let server_ls = home
            .join(".antigravity-server")
            .join("bin/abc123/extensions/antigravity/bin/language_server_linux_x64");
        let server_insiders_ls = home
            .join(".antigravity-server-insiders")
            .join("bin/def456/extensions/antigravity/bin/language_server_linux_x64");
        let vscode_server_ext =
            home.join(".vscode-server/extensions/google.google-antigravity-1.14.0");
        let vscode_server_ls = vscode_server_ext.join("bin/language_server_linux_x64");
        let vscode_insiders_ext =
            home.join(".vscode-server-insiders/extensions/google.antigravity-1.14.0");
        let vscode_insiders_ls = vscode_insiders_ext.join("bin/language_server_linux_x64");
        let unrelated_ext = home.join(".vscode-server/extensions/ms-python.python-2025.0.0");
        let unrelated_ls = unrelated_ext.join("bin/language_server_linux_x64");

        for file in [
            &server_ls,
            &server_insiders_ls,
            &vscode_server_ls,
            &vscode_insiders_ls,
            &unrelated_ls,
        ] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"\x7fELF").unwrap();
        }

        let expand = |raw: &str| {
            if let Some(rest) = raw.strip_prefix("~/") {
                home.join(rest)
            } else {
                root.path().join("sys").join(raw.trim_start_matches('/'))
            }
        };

        let mut installs = Vec::new();
        collect_linux_installations(&mut installs, expand);
        // Repeated collection must preserve deduplication.
        collect_linux_installations(&mut installs, expand);

        let expected_roots = [
            home.join(".antigravity-server"),
            home.join(".antigravity-server-insiders"),
            vscode_server_ext,
            vscode_insiders_ext,
        ];
        assert_eq!(installs.len(), expected_roots.len(), "{installs:?}");
        for expected in &expected_roots {
            assert!(
                installs.contains(expected),
                "missing expected Linux remote root: {}",
                expected.display()
            );
        }
        assert!(
            !installs.contains(&unrelated_ext),
            "unrelated extension must not be discovered"
        );

        let discovered_targets: Vec<PathBuf> = installs
            .iter()
            .flat_map(|inst| find_targets_in_path(inst))
            .filter(|t| t.kind == TargetKind::LanguageServer)
            .map(|t| t.path)
            .collect();
        for expected_bin in [
            &server_ls,
            &server_insiders_ls,
            &vscode_server_ls,
            &vscode_insiders_ls,
        ] {
            assert!(
                discovered_targets.contains(expected_bin),
                "missing language server target: {}",
                expected_bin.display()
            );
        }
        assert!(
            !discovered_targets.contains(&unrelated_ls),
            "unrelated extension binary must not be discovered"
        );
    }

    #[cfg(unix)]
    #[test]
    fn directory_links_are_skipped_and_path_links_resolve_to_the_cli() {
        let root = tempfile::tempdir().unwrap();
        let actual_dir = root.path().join("actual");
        let linked_dir = root.path().join("links");
        std::fs::create_dir(&actual_dir).unwrap();
        std::fs::create_dir(&linked_dir).unwrap();
        let cli = actual_dir.join("antigravity");
        std::fs::write(&cli, cli_fixture(true, false)).unwrap();
        let link = linked_dir.join("agy");
        std::os::unix::fs::symlink(&cli, &link).unwrap();
        std::os::unix::fs::symlink(&actual_dir, linked_dir.join("bin")).unwrap();
        std::os::unix::fs::symlink(&actual_dir, root.path().join("linked-install")).unwrap();
        assert!(find_targets_in_path(&link).is_empty());
        assert!(find_targets_in_path(&linked_dir).is_empty());
        assert!(find_targets_in_path(&root.path().join("linked-install")).is_empty());
        assert_eq!(
            cli_files_in_dirs(&[linked_dir]),
            vec![std::fs::canonicalize(&cli).unwrap()]
        );
        assert!(std::fs::symlink_metadata(link)
            .unwrap()
            .file_type()
            .is_symlink());
    }
}

pub fn get_quick_status() -> SystemComponentsStatus {
    let installs = find_installations();
    status_for_installations(&installs)
}

fn status_for_installations(installs: &[PathBuf]) -> SystemComponentsStatus {
    let mut status = SystemComponentsStatus::default();
    status.has_installations = !installs.is_empty();
    let mut scanned = std::collections::HashSet::new();

    for inst in installs {
        let app = if inst.join("Contents").is_dir() {
            inst.join("Contents/Resources/app")
        } else {
            inst.join("resources/app")
        };
        // Presence of the installed application is independent of a known patch pattern.
        let ide_present = inst.join("Antigravity IDE.exe").is_file()
            || app.join("product.json").is_file()
            || (inst
                .file_name()
                .is_some_and(|n| n.to_string_lossy().contains("IDE.app"))
                && inst.join("Contents/MacOS").is_dir());
        if ide_present {
            status.ide_installations.push(inst.clone());
            if !app.join("package.json").is_file()
                || !(app.join("out/main.js").is_file()
                    || app.join("out/vs/code/electron-main/main.js").is_file())
            {
                status.incomplete_ide_installations.push(inst.clone());
            }
            status.ide_cli_available |= app.join("out/cli.js").is_file();
        }
        for name in [
            "agy.cmd",
            "agy.ps1",
            "agy",
            "antigravity-ide.cmd",
            "antigravity-ide",
            "antigravity-cli.cmd",
            "antigravity-cli.ps1",
            "antigravity-cli",
        ] {
            let launcher = inst.join("bin").join(name);
            if launcher.is_file() && !native_executable(&launcher) {
                status.cli_launchers.push(launcher);
            }
        }
        let targets = find_targets_in_path(inst);
        for t in targets {
            // A CLI on PATH can also sit under an installation root; scan each
            // large executable once per status refresh.
            let canonical = std::fs::canonicalize(&t.path).unwrap_or_else(|_| t.path.clone());
            if !scanned.insert((canonical, t.kind)) {
                continue;
            }
            // The separate Antigravity app also ships resources/app.asar; an
            // archive without IDE code says nothing about the IDE.
            if t.kind == TargetKind::IdeAsar
                && crate::core::asar::has_ide_entry(&t.path) == Some(false)
            {
                continue;
            }
            let state = crate::core::patcher::check_target_state(&t);
            match t.kind {
                TargetKind::LanguageServer => {
                    update_component_state(&mut status.core_status, state);
                }
                TargetKind::IdeMainJs | TargetKind::IdeAsar => {
                    update_component_state(&mut status.ide_status, state);
                }
                TargetKind::AgyCli => {
                    update_component_state(&mut status.cli_status, state);
                }
            }
        }
        if status.asar_version.is_none() {
            if let Some(asar) = find_asar_in_path(inst) {
                status.asar_version = read_asar_package_version(&asar);
            }
        }
    }

    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in [
                "agy.cmd",
                "agy.ps1",
                "agy",
                "antigravity-ide.cmd",
                "antigravity-ide",
                "antigravity-cli.cmd",
                "antigravity-cli.ps1",
                "antigravity-cli",
            ] {
                let path = dir.join(name);
                if path.is_file()
                    && !native_executable(&path)
                    && !status.cli_launchers.contains(&path)
                {
                    status.cli_launchers.push(path);
                }
            }
        }
    }

    status
}
