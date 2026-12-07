use crate::system::{fs_utils::robust_write_file, service::RelayBackup};
use std::{fs, io::ErrorKind, path::PathBuf};

pub(super) struct RelayUpdate {
    previous: RelayBackup,
    settings: Vec<Setting>,
    replacement_attempted: bool,
}

impl RelayUpdate {
    pub(super) fn capture() -> Result<Self, String> {
        let paths = [
            super::config::context_path(),
            super::relay::iface_conf_path(),
            super::relay::upstream_conf_path(),
            super::relay::mode_conf_path(),
            super::relay::listen_conf_path(),
            super::relay::service_source_record_path(),
            super::rank::rank_path(),
            #[cfg(windows)]
            super::relay::log_dir().join("dns-rules.json"),
            #[cfg(target_os = "linux")]
            super::linux_dns::state_path(),
        ];
        Ok(Self {
            previous: RelayBackup::capture()?,
            settings: paths
                .into_iter()
                .map(Setting::capture)
                .collect::<Result<_, _>>()?,
            replacement_attempted: false,
        })
    }

    pub(super) fn start(&mut self) -> Result<(), String> {
        crate::system::service::enable(self.previous.registered, &mut self.replacement_attempted)
    }

    /// Commits the staged relay update once every downstream setup step
    /// (`hosts`, NRPT / split-DNS / Linux DNS, and cache flush) has succeeded.
    pub(super) fn commit(self) {
        let _ = self;
    }

    pub(super) fn rollback(self) -> Result<(), String> {
        if self.replacement_attempted {
            self.previous.stop_replacement()?;
        }
        restore_settings(self.settings)?;
        super::relay::clear_settings_cache();
        if self.replacement_attempted {
            self.previous.restore()?;
        }
        Ok(())
    }
}

struct Setting {
    path: PathBuf,
    before: Option<Vec<u8>>,
}

impl Setting {
    fn capture(path: PathBuf) -> Result<Self, String> {
        let before = read_optional(&path)?;
        Ok(Self { path, before })
    }
}

fn read_optional(path: &std::path::Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn restore_settings(settings: Vec<Setting>) -> Result<(), String> {
    for Setting { path, before } in settings {
        if read_optional(&path)? != before {
            match before {
                Some(bytes) => robust_write_file(&path, &bytes)?,
                None => fs::remove_file(&path)
                    .map_err(|error| format!("{}: {error}", path.display()))?,
            }
        }
    }
    Ok(())
}

/// True only when an existing installation is genuinely healthy and must be
/// preserved via rollback if replacement startup fails (#76). Requires active
/// non-retired DNS rules, zero retired legacy rules (e.g. `37.230.192.51`), and
/// a live previous relay answering on its DNS port.
pub(super) fn is_previously_healthy(
    non_retired_rules: usize,
    retired_rules: usize,
    old_relay_alive: bool,
) -> bool {
    non_retired_rules > 0 && retired_rules == 0 && old_relay_alive
}

pub(super) fn allow_relay_fallback(
    startup: Result<(), String>,
    previously_healthy: bool,
    fallback_supported: bool,
) -> Result<Option<String>, String> {
    match startup {
        Ok(()) => Ok(None),
        Err(error) if previously_healthy || !fallback_supported => Err(error),
        Err(error) => Ok(Some(error)),
    }
}

pub(super) fn finish_staging<T>(
    staged: Result<T, String>,
    rollback: impl FnOnce() -> Result<(), String>,
) -> Result<T, String> {
    staged.map_err(|error| match rollback() {
        Ok(()) => error,
        Err(rollback_error) => {
            format!("{error}. Не удалось полностью восстановить релей: {rollback_error}")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_start_failure_during_upgrade_restores_settings_before_commit() {
        let dir = tempfile::tempdir().unwrap();
        let context = dir.path().join("network-user.json");
        let new_iface = dir.path().join("iface.conf");
        let nrpt = dir.path().join("existing-dns-rules");
        fs::write(&context, b"existing context").unwrap();
        fs::write(&nrpt, b"existing DNS").unwrap();
        let settings = [context.clone(), new_iface.clone()]
            .into_iter()
            .map(Setting::capture)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let staged = (|| {
            fs::write(&context, b"replacement context").unwrap();
            fs::write(&new_iface, b"5").unwrap();
            allow_relay_fallback(Err("injected relay start failure".into()), true, true)
        })();
        let result = finish_staging(staged, || restore_settings(settings))
            .and_then(|_| fs::write(&nrpt, b"new DNS rules").map_err(|e| e.to_string()));
        assert_eq!(result.unwrap_err(), "injected relay start failure");
        assert_eq!(fs::read(context).unwrap(), b"existing context");
        assert_eq!(fs::read(nrpt).unwrap(), b"existing DNS");
        assert!(!new_iface.exists());
    }

    #[test]
    fn fresh_install_can_use_a_supported_fallback_or_fail_without_one() {
        let failure = || Err("relay unavailable".into());
        assert_eq!(
            allow_relay_fallback(failure(), false, true),
            Ok(Some("relay unavailable".into()))
        );
        assert_eq!(
            allow_relay_fallback(failure(), false, false),
            failure().map(|_| None)
        );
        assert_eq!(allow_relay_fallback(Ok(()), true, true), Ok(None));
    }

    #[test]
    fn broken_or_retired_previous_install_does_not_block_fallback_into_mismatch() {
        // #76: 36 retired NRPT rules (37.230.192.51) and dead port 53 -> NOT healthy.
        assert!(!is_previously_healthy(0, 36, false));
        // Non-retired rules exist, but old relay does not answer port 53 -> NOT healthy.
        assert!(!is_previously_healthy(36, 0, false));
        // Mixed retired + active rules even if relay responds -> NOT healthy (needs cleanup).
        assert!(!is_previously_healthy(30, 5, true));
        // Fresh install -> NOT healthy.
        assert!(!is_previously_healthy(0, 0, false));
        // Healthy existing setup: live old relay AND non-retired rules only.
        assert!(is_previously_healthy(36, 0, true));

        // Upgrading over broken v3.0.1 (#76) allows fallback instead of rolling back.
        let previously_healthy = is_previously_healthy(0, 36, false);
        assert_eq!(
            allow_relay_fallback(Err("port 53 blocked".into()), previously_healthy, true),
            Ok(Some("port 53 blocked".into()))
        );
    }

    #[test]
    fn deferred_commit_rollback_restores_service_source_sha256_and_listen_conf() {
        let dir = tempfile::tempdir().unwrap();
        let listen_conf = dir.path().join("listen.conf");
        let source_sha = dir.path().join("service-source.sha256");
        let rank_conf = dir.path().join("proxy_rank.conf");
        fs::write(&listen_conf, b"127.0.0.53\n").unwrap();
        fs::write(&source_sha, b"old-source-hash old-installed-hash\n").unwrap();

        let settings = [listen_conf.clone(), source_sha.clone(), rank_conf.clone()]
            .into_iter()
            .map(Setting::capture)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        // Simulate staged relay start succeeding, followed by a late apply failure before commit().
        fs::write(&listen_conf, b"127.0.0.54\n").unwrap();
        fs::write(&source_sha, b"new-source-hash new-installed-hash\n").unwrap();
        fs::write(&rank_conf, b"new rank\n").unwrap();
        let late_apply: Result<(), String> =
            Err("simulated late nrpt/hosts failure before commit".into());
        let err = finish_staging(late_apply, || restore_settings(settings)).unwrap_err();
        assert!(err.contains("simulated late nrpt/hosts failure"), "{err}");

        assert_eq!(fs::read(&listen_conf).unwrap(), b"127.0.0.53\n");
        assert_eq!(
            fs::read(&source_sha).unwrap(),
            b"old-source-hash old-installed-hash\n"
        );
        assert!(!rank_conf.exists());
    }
}
