use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::JoinHandle;

const UPDATER_HEADER: &[u8] = b"#!/bin/bash\nset -euo pipefail\nRELEASES=https://github.com/vezlin1/antigravity-bypass-russia/releases\n";

fn sibling_updater(exe: &Path) -> Option<PathBuf> {
    if exe.file_name()? != "antigravity-bypass-russia" {
        return None;
    }
    let path = exe.with_file_name("ag-update");
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return None;
    }
    let mut bytes = [0; UPDATER_HEADER.len()];
    std::fs::File::open(&path)
        .ok()?
        .read_exact(&mut bytes)
        .ok()?;
    (bytes == UPDATER_HEADER).then_some(path)
}

pub(super) fn command() -> Option<Command> {
    let path = sibling_updater(&std::env::current_exe().ok()?)?;
    crate::system::privilege::command_as_initiator(&path)
}

pub(super) fn redraw_if_ready(check: &JoinHandle<()>) -> bool {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return false;
    }
    let mut stdin = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    let _ = io::stdout().flush();
    let start = std::time::Instant::now();
    while !check.is_finished() && start.elapsed() < crate::update_check::CHECK_TIMEOUT {
        if unsafe { libc::poll(&mut stdin, 1, 100) } != 0 {
            return false;
        }
    }
    crate::update_check::available_update().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_the_installed_helper_beside_the_binary() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("antigravity-bypass-russia");
        let helper = dir.path().join("ag-update");
        assert!(sibling_updater(&exe).is_none());
        std::fs::write(&helper, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(sibling_updater(&exe).is_none());
        std::fs::write(&helper, UPDATER_HEADER).unwrap();
        assert_eq!(sibling_updater(&exe).as_ref(), Some(&helper));
        assert!(sibling_updater(&dir.path().join("another-program")).is_none());
        std::fs::rename(&helper, dir.path().join("other")).unwrap();
        std::os::unix::fs::symlink("other", &helper).unwrap();
        assert!(sibling_updater(&exe).is_none());
    }
}
