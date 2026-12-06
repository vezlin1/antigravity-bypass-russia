use crate::core::detector::{
    find_installations, find_targets_in_path, get_quick_status, TargetKind,
};
use crate::core::patcher::{check_target_state, BinaryState};
use crate::model_status::State as ModelState;
use crate::ui::style::{self, paint, Tone};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

/// One status: what it means and what it says.
type Status = (Tone, &'static str);

#[derive(Default)]
struct ProblemFiles {
    core: Option<String>,
    ide: Option<String>,
    cli: Option<String>,
}

fn needs_problem_file(state: Option<BinaryState>) -> bool {
    matches!(
        state,
        Some(BinaryState::Unknown | BinaryState::PartiallyPatched)
    )
}

fn problematic_target_files(
    status: &crate::core::detector::SystemComponentsStatus,
) -> ProblemFiles {
    let mut found = ProblemFiles::default();
    if !(needs_problem_file(status.core_status)
        || needs_problem_file(status.ide_status)
        || needs_problem_file(status.cli_status))
    {
        return found;
    }
    let mut scanned = HashSet::new();
    for inst in find_installations() {
        for target in find_targets_in_path(&inst) {
            let canonical =
                std::fs::canonicalize(&target.path).unwrap_or_else(|_| target.path.clone());
            if !scanned.insert((canonical, target.kind)) {
                continue;
            }
            if target.kind == TargetKind::IdeAsar
                && crate::core::asar::has_ide_entry(&target.path) == Some(false)
            {
                continue;
            }
            let expected_state = match target.kind {
                TargetKind::LanguageServer => status.core_status,
                TargetKind::IdeMainJs | TargetKind::IdeAsar => status.ide_status,
                TargetKind::AgyCli => status.cli_status,
            };
            if !needs_problem_file(expected_state) {
                continue;
            }
            let slot = match target.kind {
                TargetKind::LanguageServer => &mut found.core,
                TargetKind::IdeMainJs | TargetKind::IdeAsar => &mut found.ide,
                TargetKind::AgyCli => &mut found.cli,
            };
            if slot.is_some() {
                continue;
            }
            let state = check_target_state(&target);
            if matches!(state, BinaryState::Unknown | BinaryState::PartiallyPatched)
                && (Some(state) == expected_state || expected_state == Some(BinaryState::Unknown))
            {
                let file_name = target
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| target.name.clone());
                *slot = Some(file_name);
            }
        }
    }
    found
}

fn hosts_have_google_ip(entries: &[(String, Ipv4Addr)]) -> bool {
    entries
        .iter()
        .any(|(_, ip)| crate::net::resolvers::looks_google(&IpAddr::V4(*ip)))
}

fn hosts_complete_without_primary(entries: &[(String, Ipv4Addr)], daily_configured: bool) -> bool {
    if !daily_configured {
        return false;
    }
    let required: Vec<_> = crate::net::provider::NRPT_AGENT
        .iter()
        .copied()
        .filter(|host| *host != crate::net::provider::PRIMARY_CLOUD_CODE)
        .collect();
    required.iter().all(|host| {
        entries
            .iter()
            .any(|(entry_host, _)| entry_host.eq_ignore_ascii_case(host))
    })
}

pub fn banner() {
    println!();
    println!(
        "{}{}  {}",
        style::INDENT,
        style::bold(&paint(Tone::Accent, "ANTIGRAVITY BYPASS RUSSIA")),
        paint(Tone::Muted, concat!("v", env!("CARGO_PKG_VERSION")))
    );
    println!(
        "{}{}\n",
        style::INDENT,
        paint(
            Tone::Muted,
            "Открытая утилита обхода блокировок с чистым откатом"
        )
    );
}

pub fn print_dashboard() {
    let (rules, _, _) = crate::net::nrpt::get_nrpt_status_info();
    let running = crate::system::service::running_state();
    let hosts_entries = crate::net::hosts::owned_entries().ok();
    let hosts_count = hosts_entries.as_ref().map(Vec::len);
    let google_ip_in_hosts = hosts_entries.as_deref().is_some_and(hosts_have_google_ip);
    let primary_skipped_complete = hosts_entries.as_deref().is_some_and(|entries| {
        hosts_complete_without_primary(entries, crate::diagnostics::daily_endpoint_configured())
    });
    let matches_current = if matches!(running, Ok(true)) {
        crate::system::service::installed_matches_current()
    } else {
        None
    };
    let should_probe_relay =
        matches!(running, Ok(true)) || rules > 0 || hosts_count.is_some_and(|count| count > 0);
    let relay_ok = should_probe_relay.then(|| {
        let listen_ip = crate::net::relay::listen_ipv4();
        let health_ok = crate::net::relay_ready_on(listen_ip, Duration::from_millis(150));
        if health_ok && matches_current == Some(true) {
            crate::net::relay_dns_health_on(listen_ip, Duration::from_millis(150))
        } else {
            health_ok
        }
    });
    let status = get_quick_status();
    let problem_files = problematic_target_files(&status);
    let cli = if status.cli_status.is_none() && !status.cli_launchers.is_empty() {
        (Tone::Warn, "Нужна проверка".to_owned())
    } else {
        component_status(status.cli_status, problem_files.cli.as_deref())
    };
    let model = crate::model_status::snapshot();
    let model_tone = match model.state {
        ModelState::RegionBlocked | ModelState::DeadLocalProxy => Tone::Error,
        _ if model.warning() => Tone::Warn,
        _ => Tone::Muted,
    };
    let network = network_status(
        rules,
        running.as_ref().ok().copied(),
        hosts_count,
        google_ip_in_hosts,
        primary_skipped_complete,
        relay_ok,
    );
    let service = service_status(
        running.ok(),
        matches_current,
        relay_ok,
        network.0 != Tone::Muted,
        crate::net::relay::read_stats(),
        crate::net::web_rules_status(),
        crate::net::route_health::now_ms(),
    );
    let core = component_status(status.core_status, problem_files.core.as_deref());
    let ide = ide_display_status(&status, problem_files.ide.as_deref());
    let rows = [
        row("Обход", network),
        row("Фоновая служба", (service.0, &service.1)),
        row("Antigravity", (core.0, &core.1)),
        row("Antigravity IDE", (ide.0, &ide.1)),
        row("Antigravity CLI", (cli.0, &cli.1)),
        row("Модель (журнал)", (model_tone, model.label())),
    ];
    style::panel("Текущий статус", &rows);
    println!();
}

/// Whether the service runs, how many queries it answered and when it last
/// followed a VPN change.
fn service_status(
    running: Option<bool>,
    matches_current: Option<bool>,
    relay_ready: Option<bool>,
    bypass_on: bool,
    stats: Option<crate::net::relay::ServiceStats>,
    web: Option<(bool, Option<u64>)>,
    now_ms: u64,
) -> (Tone, String) {
    match running {
        None => (Tone::Warn, "Не удалось проверить".into()),
        Some(false) if bypass_on => (Tone::Warn, "Не запущена — выберите пункт 1".into()),
        Some(false) => (Tone::Muted, "Выключена".into()),
        Some(true) if matches_current == Some(false) => {
            (Tone::Warn, "Работает (устаревшая версия — пункт 1)".into())
        }
        Some(true) if relay_ready == Some(false) => {
            (Tone::Warn, "Запущена, но не отвечает — пункт 1".into())
        }
        Some(true) => {
            let mut parts = vec!["Работает".to_owned()];
            if let Some(stats) = stats {
                let forms = ["ответ", "ответа", "ответов"];
                parts.push(format!(
                    "{} {}",
                    stats.answered,
                    style::plural(stats.answered, forms)
                ));
            }
            if let Some((_, Some(switched))) = web {
                let seconds = now_ms.saturating_sub(switched) / 1000;
                parts.push(format!("VPN переключён {}", style::ago(seconds)));
            }
            (Tone::Ok, parts.join(" · "))
        }
    }
}

fn row(label: &str, (tone, text): (Tone, &str)) -> String {
    format!("{label:<17} {}", style::status(tone, text))
}

fn network_status(
    rules: usize,
    service_running: Option<bool>,
    hosts_count: Option<usize>,
    hosts_has_google_ip: bool,
    primary_skipped_complete: bool,
    relay_ready: Option<bool>,
) -> Status {
    if hosts_has_google_ip {
        return (Tone::Error, "Утечка: прямой IP Google в hosts — пункт 1");
    }
    let full_agent = crate::net::provider::NRPT_AGENT.len();
    match hosts_count {
        Some(count)
            if count == full_agent || (primary_skipped_complete && count + 1 == full_agent) =>
        {
            if relay_ready == Some(false) || service_running == Some(false) {
                return (Tone::Warn, "Частично (служба не отвечает — пункт 1)");
            }
            if service_running.is_none() && relay_ready != Some(true) {
                return (Tone::Warn, "Не удалось проверить фоновую службу");
            }
            return (Tone::Ok, "Включён");
        }
        Some(count) if count > 0 => return (Tone::Warn, "Включён не полностью"),
        None => return (Tone::Warn, "Не удалось проверить системный список адресов"),
        _ => {}
    }
    match (rules, service_running) {
        (_, None) => (Tone::Warn, "Не удалось проверить фоновую службу"),
        (count, _) if count > 0 && relay_ready == Some(false) => {
            (Tone::Warn, "Служба не отвечает — пункт 1")
        }
        (count, _) if count > 0 => (Tone::Warn, "Нужна проверка"),
        (_, Some(true)) => (Tone::Warn, "Нужна проверка"),
        _ => (Tone::Muted, "Выключен"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::detector::SystemComponentsStatus;
    use crate::core::patcher::BinaryState;
    use std::path::PathBuf;

    #[test]
    fn ide_display_status_reflects_patch_state() {
        let mut status = SystemComponentsStatus::default();
        assert_eq!(
            ide_display_status(&status, None),
            (Tone::Muted, "Не найдена".into())
        );

        status.ide_installations.push(PathBuf::from("/ide"));
        assert_eq!(
            ide_display_status(&status, None),
            (Tone::Ok, "Установлена".into())
        );

        status.ide_status = Some(BinaryState::Stock);
        assert_eq!(
            ide_display_status(&status, None),
            (Tone::Warn, "Не настроено".into())
        );

        status.ide_status = Some(BinaryState::Patched);
        assert_eq!(
            ide_display_status(&status, None),
            (Tone::Ok, "Настроено".into())
        );

        status.ide_status = Some(BinaryState::Unknown);
        assert_eq!(
            ide_display_status(&status, Some("extension.js")),
            (Tone::Warn, "Не поддерживается (extension.js)".into())
        );

        status.ide_status = Some(BinaryState::PartiallyPatched);
        assert_eq!(
            ide_display_status(&status, Some("main.js")),
            (Tone::Warn, "Настроено частично (main.js)".into())
        );

        status
            .incomplete_ide_installations
            .push(PathBuf::from("/ide"));
        assert_eq!(
            ide_display_status(&status, Some("extension.js")),
            (Tone::Warn, "Переустановите Antigravity IDE".into())
        );
    }

    #[test]
    fn component_status_distinguishes_unknown_from_partial_patch_with_filename() {
        assert_eq!(
            component_status(Some(BinaryState::Unknown), Some("extension.js")),
            (Tone::Warn, "Не поддерживается (extension.js)".into())
        );
        assert_eq!(
            component_status(Some(BinaryState::Unknown), None),
            (Tone::Warn, "Версия не поддерживается".into())
        );
        assert_eq!(
            component_status(Some(BinaryState::PartiallyPatched), Some("agy")),
            (Tone::Warn, "Настроено частично (agy)".into())
        );
        assert_eq!(
            component_status(Some(BinaryState::PartiallyPatched), None),
            (Tone::Warn, "Настроено частично — пункт 1/6".into())
        );
    }

    #[test]
    fn service_row_says_whether_it_runs_and_what_it_did() {
        use crate::net::relay::ServiceStats;
        let stats = Some(ServiceStats {
            started_ms: 0,
            answered: 128,
        });
        let now = 1_000_000;
        assert_eq!(
            service_status(
                Some(true),
                Some(true),
                Some(true),
                true,
                stats.clone(),
                Some((true, Some(now - 300_000))),
                now
            ),
            (
                Tone::Ok,
                "Работает · 128 ответов · VPN переключён 5 мин назад".into()
            )
        );
        assert_eq!(
            service_status(
                Some(true),
                None,
                Some(true),
                true,
                None,
                Some((false, None)),
                now
            ),
            (Tone::Ok, "Работает".into())
        );
        assert_eq!(
            service_status(
                Some(true),
                Some(false),
                Some(true),
                true,
                stats.clone(),
                None,
                now
            ),
            (Tone::Warn, "Работает (устаревшая версия — пункт 1)".into())
        );
        assert_eq!(
            service_status(
                Some(true),
                Some(true),
                Some(false),
                true,
                stats.clone(),
                None,
                now
            ),
            (Tone::Warn, "Запущена, но не отвечает — пункт 1".into())
        );
        assert_eq!(
            service_status(
                Some(false),
                None,
                Some(false),
                true,
                stats.clone(),
                None,
                now
            )
            .0,
            Tone::Warn
        );
        assert_eq!(
            service_status(Some(false), None, None, false, stats, None, now),
            (Tone::Muted, "Выключена".into())
        );
        assert_eq!(
            service_status(None, None, None, true, None, None, now).0,
            Tone::Warn
        );
    }

    #[test]
    fn network_status_flags_google_hosts_leak_and_dead_service_and_accepts_healthy_bypass() {
        let complete = crate::net::provider::NRPT_AGENT.len();
        // #99: direct Google IP in hosts must always be red error, even when service is healthy.
        assert_eq!(
            network_status(30, Some(true), Some(complete), true, false, Some(true)),
            (Tone::Error, "Утечка: прямой IP Google в hosts — пункт 1")
        );
        assert!(hosts_have_google_ip(&[(
            "cloudcode-pa.googleapis.com".into(),
            Ipv4Addr::new(172, 217, 116, 4)
        )]));
        assert!(!hosts_have_google_ip(&[(
            "cloudcode-pa.googleapis.com".into(),
            Ipv4Addr::new(45, 131, 64, 204)
        )]));

        // #91: dead or unresponsive service must never show green even with 4 hosts entries.
        assert_eq!(
            network_status(30, Some(false), Some(complete), false, false, Some(false)),
            (Tone::Warn, "Частично (служба не отвечает — пункт 1)")
        );
        assert_eq!(
            network_status(30, Some(true), Some(complete), false, false, Some(false)),
            (Tone::Warn, "Частично (служба не отвечает — пункт 1)")
        );
        assert_eq!(
            network_status(0, None, Some(complete), false, false, None),
            (Tone::Warn, "Не удалось проверить фоновую службу")
        );

        // Healthy complete bypass (all 4 hosts or 3 non-primary hosts in daily mode) + ready relay.
        for rules in [0, 1, 30] {
            assert_eq!(
                network_status(rules, Some(true), Some(complete), false, false, Some(true)),
                (Tone::Ok, "Включён")
            );
            assert_eq!(
                network_status(
                    rules,
                    Some(true),
                    Some(complete - 1),
                    false,
                    true,
                    Some(true)
                ),
                (Tone::Ok, "Включён")
            );
            assert_eq!(
                network_status(rules, Some(true), Some(1), false, false, Some(true)),
                (Tone::Warn, "Включён не полностью")
            );
            assert_eq!(
                network_status(rules, Some(true), None, false, false, Some(true)).1,
                "Не удалось проверить системный список адресов"
            );
        }
        assert_eq!(
            network_status(0, Some(false), Some(0), false, false, None),
            (Tone::Muted, "Выключен")
        );
        assert_eq!(
            network_status(10, Some(true), Some(0), false, false, Some(false)),
            (Tone::Warn, "Служба не отвечает — пункт 1")
        );
        for (rules, service) in [(1, Some(true)), (0, Some(true)), (1, Some(false))] {
            assert_eq!(
                network_status(rules, service, Some(0), false, false, Some(true)),
                (Tone::Warn, "Нужна проверка")
            );
        }
        assert_eq!(
            network_status(1, None, Some(0), false, false, None).1,
            "Не удалось проверить фоновую службу"
        );
    }
}

fn ide_display_status(
    status: &crate::core::detector::SystemComponentsStatus,
    problem_file: Option<&str>,
) -> (Tone, String) {
    if !status.incomplete_ide_installations.is_empty() {
        (Tone::Warn, "Переустановите Antigravity IDE".into())
    } else if let Some(state) = status.ide_status {
        component_status(Some(state), problem_file)
    } else if !status.ide_installations.is_empty() {
        (Tone::Ok, "Установлена".into())
    } else {
        (Tone::Muted, "Не найдена".into())
    }
}

fn component_status(status: Option<BinaryState>, problem_file: Option<&str>) -> (Tone, String) {
    match status {
        Some(BinaryState::Patched) => (Tone::Ok, "Настроено".into()),
        Some(BinaryState::Stock) => (Tone::Warn, "Не настроено".into()),
        Some(BinaryState::Unknown) => match problem_file {
            Some(file) => (
                Tone::Warn,
                format!("Не поддерживается ({})", style::fit(file, 28)),
            ),
            None => (Tone::Warn, "Версия не поддерживается".into()),
        },
        Some(BinaryState::PartiallyPatched) => match problem_file {
            Some(file) => (
                Tone::Warn,
                format!("Настроено частично ({})", style::fit(file, 28)),
            ),
            None => (Tone::Warn, "Настроено частично — пункт 1/6".into()),
        },
        None => (Tone::Muted, "Не найдено".into()),
    }
}
