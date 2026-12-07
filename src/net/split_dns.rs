//! macOS /etc/resolver files, with one transaction per normalized domain.
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

const MARKER: &str = "# ANTIGRAVITY-BYPASS-RUSSIA";

pub fn preflight(directory: &Path, domains: &[&str]) -> Result<(), String> {
    for domain in domains {
        let path = directory.join(domain.trim_start_matches('.'));
        match fs::metadata(&path) {
            Ok(_) if !crate::system::journal::verify_recorded_file(&path)? => {
                return Err(format!("Уже существует DNS-настройка {}. Файл сохранён; устраните конфликт перед включением обхода.", path.display()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Ok(())
}

fn normalized_rules(rules: &[(String, String)]) -> Result<BTreeMap<String, String>, String> {
    let mut normalized = BTreeMap::new();
    for (domain, servers) in rules {
        let domain = domain.trim_start_matches('.').to_ascii_lowercase();
        if domain.is_empty() || domain.contains(['/', '\\']) || domain == ".." {
            return Err("Некорректное имя DNS-домена".into());
        }
        if servers.is_empty()
            || servers
                .split(';')
                .any(|s| s.parse::<std::net::IpAddr>().is_err())
        {
            return Err(format!("Некорректный DNS-сервер для {domain}"));
        }
        if normalized
            .insert(domain.clone(), servers.clone())
            .is_some_and(|old| old != *servers)
        {
            return Err(format!("Разные DNS-серверы для {domain}"));
        }
    }
    Ok(normalized)
}

/// Validate the full plan without changing resolver files or their backups.
pub fn prepare(
    directory: &Path,
    rules: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    let rules = normalized_rules(rules)?;
    preflight(
        directory,
        &rules.keys().map(String::as_str).collect::<Vec<_>>(),
    )?;
    Ok(rules.into_iter().collect())
}

fn build_resolver_content(domain: &str, servers: &str) -> Result<String, String> {
    let mut content = format!("{MARKER}\ndomain {domain}\n");
    for server in servers.split(';').filter(|s| !s.is_empty()) {
        let ip: std::net::IpAddr = server.parse().map_err(|_| "Некорректный DNS-сервер")?;
        content.push_str(&format!("nameserver {ip}\n"));
    }
    // The local worker may need the complete HTTPS DNS deadline before a
    // provider answers. Keep the shorter timeout for direct UDP resolvers.
    let timeout = if servers.split(';').any(|s| {
        s.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    }) {
        5
    } else {
        2
    };
    content.push_str(&format!("port 53\nsearch_order 1\ntimeout {timeout}\n"));
    Ok(content)
}

struct AppliedResolver {
    path: PathBuf,
    before: Option<Vec<u8>>,
    written: Vec<u8>,
}

fn rollback_applied(applied: Vec<AppliedResolver>) -> Result<(), String> {
    let mut errors = Vec::new();
    for entry in applied.into_iter().rev() {
        let result = match entry.before {
            None => crate::system::journal::restore(&entry.path).map(|_| ()),
            Some(previous) => crate::system::journal::apply(
                &entry.path,
                Some(entry.written.as_slice()),
                &previous,
                "split-dns",
            ),
        };
        if let Err(error) = result {
            errors.push(format!("{}: {error}", entry.path.display()));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn apply_with(
    directory: &Path,
    rules: &[(String, String)],
    mut write_resolver: impl FnMut(&Path, Option<&[u8]>, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let rules = prepare(directory, rules)?;
    fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    let mut applied: Vec<AppliedResolver> = Vec::with_capacity(rules.len());
    for (domain, servers) in rules {
        let path = directory.join(&domain);
        let step: Result<(), String> = (|| {
            let before = match fs::read(&path) {
                Ok(bytes) => Some(bytes),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.to_string()),
            };
            let content = build_resolver_content(&domain, &servers)?;
            let bytes = content.into_bytes();
            write_resolver(&path, before.as_deref(), &bytes)?;
            let was_created = before.is_none();
            applied.push(AppliedResolver {
                path: path.clone(),
                before,
                written: bytes,
            });
            #[cfg(unix)]
            if was_created {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
                    .map_err(|e| e.to_string())?;
            }
            #[cfg(not(unix))]
            let _ = was_created;
            Ok(())
        })();
        if let Err(error) = step {
            return match rollback_applied(applied) {
                Ok(()) => Err(error),
                Err(rollback_error) => Err(format!(
                    "{error}. Не удалось откатить /etc/resolver: {rollback_error}"
                )),
            };
        }
    }
    Ok(())
}

pub fn apply(directory: &Path, rules: &[(String, String)]) -> Result<(), String> {
    apply_with(directory, rules, |path, before, after| {
        crate::system::journal::apply(path, before, after, "split-dns")
    })
}

pub fn remove(directory: &Path, domains: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    let unique: std::collections::BTreeSet<_> =
        domains.iter().map(|d| d.trim_start_matches('.')).collect();
    for domain in unique {
        let path = directory.join(domain);
        match crate::system::journal::restore(&path) {
            Ok(false) if fs::read_to_string(&path).is_ok_and(|s| s.contains(MARKER)) => errors
                .push(format!(
                    "{}: старый resolver без backup сохранён",
                    path.display()
                )),
            Err(error) => errors.push(format!("{}: {error}", path.display())),
            _ => {}
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preparation_preserves_existing_settings_and_apply_rechecks_user_edits() {
        let dir = tempfile::tempdir().unwrap();
        let initial = vec![("a.test".into(), "127.0.0.1".into())];
        apply(dir.path(), &initial).unwrap();
        let path = dir.path().join("a.test");
        let before = fs::read(&path).unwrap();
        let updated = vec![
            ("a.test".into(), "192.0.2.1".into()),
            ("z.test".into(), "192.0.2.2".into()),
        ];
        let plan = prepare(dir.path(), &updated).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!dir.path().join("z.test").exists());
        assert!(!dir.path().join("z.test.ag-backups").exists());

        let mut conflicting = updated.clone();
        conflicting.push((".a.test".into(), "192.0.2.3".into()));
        assert!(prepare(dir.path(), &conflicting).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        let mut invalid = updated;
        invalid.push(("invalid.test".into(), "bad-ip".into()));
        assert!(prepare(dir.path(), &invalid).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);

        let custom = "nameserver 192.0.2.9\n";
        fs::write(&path, custom).unwrap();
        assert!(apply(dir.path(), &plan).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), custom);
        assert!(!dir.path().join("z.test").exists());
        assert!(!dir.path().join("z.test.ag-backups").exists());
    }

    #[test]
    fn reconfiguration_validates_every_rule_and_preserves_user_edits() {
        let dir = tempfile::tempdir().unwrap();
        let initial = vec![("a.test".into(), "127.0.0.1".into())];
        apply(dir.path(), &initial).unwrap();
        let before = fs::read(dir.path().join("a.test")).unwrap();
        let invalid = vec![
            ("a.test".into(), "192.0.2.1".into()),
            ("z.test".into(), "bad-ip".into()),
        ];
        assert!(apply(dir.path(), &invalid).is_err());
        assert_eq!(fs::read(dir.path().join("a.test")).unwrap(), before);
        assert!(!dir.path().join("z.test").exists());
        let custom = "nameserver 192.0.2.9\n";
        fs::write(dir.path().join("a.test"), custom).unwrap();
        assert!(apply(dir.path(), &initial).is_err());
        assert_eq!(
            fs::read_to_string(dir.path().join("a.test")).unwrap(),
            custom
        );
    }
    #[test]
    fn normalized_domains_roundtrip_once_and_keep_user_files() {
        let dir = tempfile::tempdir().unwrap();
        let domains = [".example.test", "example.test"];
        preflight(dir.path(), &domains).unwrap();
        let rules = domains
            .iter()
            .map(|d| (d.to_string(), "127.0.0.53".into()))
            .collect::<Vec<_>>();
        apply(dir.path(), &rules).unwrap();
        preflight(dir.path(), &domains).unwrap();
        apply(dir.path(), &rules).unwrap();
        assert!(fs::read_to_string(dir.path().join("example.test"))
            .unwrap()
            .contains("domain example.test"));
        assert!(remove(dir.path(), &domains).is_empty());
        assert!(!dir.path().join("example.test").exists());
        assert!(remove(dir.path(), &domains).is_empty());
        fs::write(dir.path().join("example.test"), "nameserver 192.0.2.1\n").unwrap();
        assert!(preflight(dir.path(), &domains).is_err());
        assert!(apply(dir.path(), &rules).is_err());
        assert!(remove(dir.path(), &domains).is_empty());
        assert_eq!(
            fs::read_to_string(dir.path().join("example.test")).unwrap(),
            "nameserver 192.0.2.1\n"
        );
    }
    #[test]
    fn conflicting_duplicate_domains_fail_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(apply(
            dir.path(),
            &[
                ("example.test".into(), "127.0.0.53".into()),
                (".example.test".into(), "192.0.2.1".into())
            ]
        )
        .is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
    #[cfg(unix)]
    #[test]
    fn new_resolver_is_readable_by_the_system_resolver() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        apply(dir.path(), &[("example.test".into(), "127.0.0.53".into())]).unwrap();
        assert_eq!(
            fs::metadata(dir.path().join("example.test"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }

    #[test]
    fn mid_apply_failure_removes_all_newly_created_resolver_files() {
        let dir = tempfile::tempdir().unwrap();
        let rules = vec![
            ("a.example.test".into(), "127.0.0.1".into()),
            ("b.example.test".into(), "127.0.0.1".into()),
            ("c.example.test".into(), "127.0.0.1".into()),
        ];
        let mut writes = 0usize;
        let err = apply_with(dir.path(), &rules, |path, before, after| {
            writes += 1;
            if writes == 3 {
                return Err("injected disk full on 3rd resolver".into());
            }
            crate::system::journal::apply(path, before, after, "split-dns")
        })
        .unwrap_err();
        assert!(err.contains("injected disk full"), "{err}");
        for domain in ["a.example.test", "b.example.test", "c.example.test"] {
            assert!(
                !dir.path().join(domain).exists(),
                "expected {domain} to be rolled back"
            );
        }
    }

    #[test]
    fn mid_apply_failure_restores_modified_and_removes_created_resolver_files() {
        let dir = tempfile::tempdir().unwrap();
        let initial = vec![("a.example.test".into(), "127.0.0.1".into())];
        apply(dir.path(), &initial).unwrap();
        let original_a = fs::read(dir.path().join("a.example.test")).unwrap();

        let updated = vec![
            ("a.example.test".into(), "192.0.2.1".into()),
            ("b.example.test".into(), "192.0.2.2".into()),
            ("c.example.test".into(), "192.0.2.3".into()),
        ];
        let mut writes = 0usize;
        let err = apply_with(dir.path(), &updated, |path, before, after| {
            writes += 1;
            if writes == 3 {
                return Err("injected failure on c.example.test".into());
            }
            crate::system::journal::apply(path, before, after, "split-dns")
        })
        .unwrap_err();
        assert!(err.contains("injected failure"), "{err}");

        // Existing managed file is restored byte-for-byte and remains journal-valid.
        assert_eq!(fs::read(dir.path().join("a.example.test")).unwrap(), original_a);
        assert!(
            crate::system::journal::verify_recorded_file(&dir.path().join("a.example.test"))
                .unwrap()
        );
        // Newly created b.example.test is removed; c.example.test was never written.
        assert!(!dir.path().join("b.example.test").exists());
        assert!(!dir.path().join("c.example.test").exists());

        // Subsequent remove still cleanly deletes the restored a.example.test.
        assert!(remove(dir.path(), &["a.example.test"]).is_empty());
        assert!(!dir.path().join("a.example.test").exists());
    }
}
