use crate::core::detector::{
    find_installation_targets, find_installations, find_targets_in_path, recover_installations,
    recover_targets_in_path, FoundTarget,
};
use crate::core::patcher::{patch_target, restore_target};
use crate::core::v8_cache::clear_ide_v8_caches;
use crate::diagnostics::attempt::{AttemptOutcome, AttemptRecorder, Operation};
use crate::net::{apply_dns_rules, remove_dns_rules, NetworkSetup, SetupProgress, SetupStage};
use crate::system::env::{display_path, expand_env_vars};
use crate::ui::dashboard::{banner, print_dashboard};
use crate::ui::style::{self, mark, paint, Tone};
use crate::ui::terminal::{clear_screen, pause, prompt, Progress, Steps};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileSetupOutcome {
    // Cancellation, missing targets, or a failed application-close check.
    Stopped,
    // All targets were attempted; individual files may have failed.
    Completed(bool),
}

impl FileSetupOutcome {
    fn succeeded(self) -> bool {
        matches!(self, Self::Completed(true))
    }
}

fn continue_setup(outcome: FileSetupOutcome, next: impl FnOnce() -> bool) -> FileSetupOutcome {
    match outcome {
        FileSetupOutcome::Stopped => FileSetupOutcome::Stopped,
        FileSetupOutcome::Completed(ok) => {
            // Run the next stage even after partial failure, preserving that failure.
            FileSetupOutcome::Completed(next() && ok)
        }
    }
}

// A failed DNS/ranking update must leave the application's endpoint alone.
// Both full setup and DNS-only setup use this same ordering.
fn configure_connection_with<T>(
    network: impl FnOnce() -> Result<T, String>,
    endpoints: impl FnOnce() -> Result<(), String>,
) -> Result<T, String> {
    let setup = network()?;
    endpoints()?;
    Ok(setup)
}

#[cfg(test)]
mod setup_tests {
    use super::{configure_connection_with, continue_setup, FileSetupOutcome};

    #[test]
    fn cancelled_or_blocked_file_setup_skips_all_following_mutations() {
        let outcome = continue_setup(FileSetupOutcome::Stopped, || {
            panic!("Cancelled setup must not change endpoints")
        });
        let outcome = continue_setup(outcome, || {
            panic!("Cancelled setup must not configure DNS or install a service")
        });
        assert_eq!(outcome, FileSetupOutcome::Stopped);
        assert!(!outcome.succeeded());
    }

    #[test]
    fn partial_setup_runs_remaining_stages_in_order_and_keeps_every_failure() {
        for files_ok in [false, true] {
            for side_ok in [false, true] {
                for network_ok in [false, true] {
                    let stages = std::cell::RefCell::new(vec!["patch files and clear caches"]);
                    let outcome = continue_setup(FileSetupOutcome::Completed(files_ok), || {
                        configure_connection_with(
                            || {
                                stages.borrow_mut().push("configure DNS");
                                if network_ok {
                                    Ok(())
                                } else {
                                    Err("network".into())
                                }
                            },
                            || {
                                stages.borrow_mut().push("configure endpoints");
                                if side_ok {
                                    Ok(())
                                } else {
                                    Err("endpoint".into())
                                }
                            },
                        )
                        .is_ok()
                    });
                    let expected = if network_ok {
                        vec![
                            "patch files and clear caches",
                            "configure DNS",
                            "configure endpoints",
                        ]
                    } else {
                        vec!["patch files and clear caches", "configure DNS"]
                    };
                    assert_eq!(*stages.borrow(), expected);
                    assert_eq!(outcome.succeeded(), files_ok && side_ok && network_ok);
                }
            }
        }
    }

    #[test]
    fn missing_daily_route_keeps_endpoint_file_unchanged_and_creates_no_override() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        let cli_override = dir.path().join("cli_endpoint.json");
        let original = b"{\"jetski.cloudCodeUrl\":\"https://cloudcode-pa.googleapis.com\"}";
        std::fs::write(&settings, original).unwrap();
        let error = configure_connection_with(
            || {
                Err::<(), _>(
                    "Нет проверенного маршрута для daily-cloudcode-pa.googleapis.com".into(),
                )
            },
            || {
                std::fs::write(&settings, b"daily endpoint").unwrap();
                std::fs::write(&cli_override, b"new override").unwrap();
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.contains("daily-cloudcode"));
        assert_eq!(std::fs::read(settings).unwrap(), original);
        assert!(!cli_override.exists());
    }
}

fn print_error_details() {
    let log = crate::net::config::directory().join("network-events.log");
    println!(
        "  {}",
        paint(
            Tone::Muted,
            &format!("Журнал для поддержки: {}", log.display())
        )
    );
}

fn operation_error(message: &str, detail: &str) {
    print_problem(2, message, detail, None);
}

/// "✗ what failed", then the cause and what the user can do about it.
/// `advice: None` derives the advice from the cause.
fn print_problem(indent: usize, message: &str, cause: &str, advice: Option<&str>) {
    crate::net::relay::log_event(&format!("{message}: {cause}"));
    let pad = " ".repeat(indent);
    eprintln!("{pad}{} {message}", mark(Tone::Error));
    let readable = readable_cause(cause);
    if !readable.is_empty() {
        eprintln!("{pad}  {} {readable}", paint(Tone::Muted, "Причина:"));
    }
    #[cfg(target_os = "macos")]
    if cause.starts_with("Защита «Управление приложениями»") {
        print_app_management_hint();
        return;
    }
    if let Some(advice) = advice.or_else(|| advice_for(cause)) {
        eprintln!("{pad}  {} {advice}", paint(Tone::Accent, "Что сделать:"));
    }
}

/// The OS error text without its numeric code, which means nothing to users.
fn readable_cause(cause: &str) -> String {
    let mut text = cause.trim().to_owned();
    while let Some(start) = text.find(" (os error ") {
        let Some(length) = text[start..].find(')') else {
            break;
        };
        text.replace_range(start..start + length + 1, "");
    }
    text
}

const ADVICE_DIAGNOSTICS: &str =
    "сохраните диагностику (пункт 7) и приложите файл к обращению на GitHub.";

/// What to do about a failure, from its cause. `None` when the cause already
/// tells the user what to do.
#[cfg(windows)]
const HOSTS_DAMAGED_ADVICE: &str = "выберите пункт 1 ещё раз — повреждённый блок исправится автоматически. Если ошибка повторится, сделайте резервную копию C:\\Windows\\System32\\drivers\\etc\\hosts, откройте его в Блокноте от имени администратора, удалите строки с ANTIGRAVITY-BYPASS-RUSSIA и старые записи googleapis.com между ними, затем повторите.";
#[cfg(not(windows))]
const HOSTS_DAMAGED_ADVICE: &str = "выберите пункт 1 ещё раз — повреждённый блок исправится автоматически. Если ошибка повторится, сделайте резервную копию /etc/hosts, откройте его через sudo (например, sudo nano /etc/hosts), удалите строки с ANTIGRAVITY-BYPASS-RUSSIA и старые записи googleapis.com между ними, затем повторите.";

#[cfg(windows)]
const HOSTS_DENIED_ADVICE: &str = "файл C:\\Windows\\System32\\drivers\\etc\\hosts заблокирован защитой антивируса или атрибутом «только чтение». Отключите защиту файла hosts в антивирусе (или добавьте его в исключения) и повторите.";
#[cfg(not(windows))]
const HOSTS_DENIED_ADVICE: &str = "нет прав на запись в /etc/hosts. Запустите утилиту через sudo; если файл защищён (атрибут chattr +i или профиль безопасности), снимите защиту и повторите.";

fn advice_for(cause: &str) -> Option<&'static str> {
    let text = cause.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
    if has(&[
        "закройте ",
        "укажите ",
        "проверьте ",
        "устраните ",
        "отключите ",
        "остановите ",
        "добавьте ",
    ]) {
        return None;
    }
    Some(
        if has(&[
            "os error 32",
            "используется другим процессом",
            "being used by another process",
        ]) {
            "закройте Antigravity (приложение, IDE и CLI) и повторите."
        } else if has(&["повреждены границы блока hosts", "нет конца блока hosts"])
        {
            HOSTS_DAMAGED_ADVICE
        } else if has(&["hosts"])
            && (has(&[
                "os error 5)",
                "os error 13)",
                "отказано в доступе",
                "access is denied",
                "permission denied",
            ]))
        {
            HOSTS_DENIED_ADVICE
        } else if has(&[
            "os error 5)",
            "os error 13)",
            "отказано в доступе",
            "access is denied",
            "permission denied",
        ]) {
            "запустите утилиту от имени администратора. Если не помогло — изменения может блокировать антивирус: добавьте папку Antigravity в его исключения."
        } else if has(&["os error 123", "синтаксическая ошибка в имени"])
        {
            "путь указан с ошибкой. Скопируйте его из адресной строки Проводника и вставьте целиком."
        } else if has(&[
            "os error 2)",
            "os error 3)",
            "не удается найти",
            "no such file",
        ]) {
            "проверьте, что папка существует. Если Antigravity установлен в другом месте, укажите путь в пункте 4."
        } else if has(&[
            "invalid_section",
            "секция за пределами файла",
            "некорректное смещение секции",
            "некорректная секция",
            "переполнение секции",
            "выходит за пределы секции",
        ]) {
            "файл Antigravity повреждён или усечён — переустановите Antigravity с официального сайта."
        } else if has(&["не поддерживается", "integrity"]) {
            "эта версия Antigravity пока не поддерживается. Скачайте свежую версию утилиты на странице релизов."
        } else if has(&["dns-провайдер обхода (doh) не ответил"]) {
            "DNS-провайдеры, через которые работает обход, недоступны из этой сети: обычно их блокирует интернет-провайдер, роутер или антивирус. Подключитесь к другой сети (например, к раздаче с телефона) или включите VPN и повторите."
        } else if has(&[
            "выход в интернет",
            "network is unreachable",
            "сеть недоступна",
        ]) {
            "проверьте подключение к интернету. Если включён VPN, временно отключите его и повторите."
        } else if has(&["заблокирован фаерволом", "wfp"]) {
            "проверьте правила фаервола/антивируса для ag_dns.exe или временно отключите VPN и повторите."
        } else if has(&["порт 53"]) {
            "системный порт для адресов занят другой программой (VPN, AdGuard или DNS-фильтр). Закройте её и повторите."
        } else if has(&[
            "маршрут",
            "подходящих адресов",
            "timed out",
            "тайм-аут",
            "время ожидания",
        ]) {
            "серверы Google не ответили. Проверьте интернет, отключите VPN или прокси и повторите через минуту."
        } else {
            ADVICE_DIAGNOSTICS
        },
    )
}

#[cfg(test)]
mod problem_tests {
    use super::{advice_for, readable_cause, ADVICE_DIAGNOSTICS};

    #[test]
    fn os_codes_are_hidden_and_common_failures_get_advice() {
        assert_eq!(
            readable_cause("C:\\x: Отказано в доступе. (os error 5)"),
            "C:\\x: Отказано в доступе."
        );
        for (cause, expected) in [
            ("Отказано в доступе. (os error 5)", "администратора"),
            (
                "файл используется другим процессом (os error 32)",
                "закройте Antigravity",
            ),
            (
                "Синтаксическая ошибка в имени файла (os error 123)",
                "адресной строки",
            ),
            ("Не удается найти указанный файл. (os error 2)", "пункте 4"),
            (
                "Версия/сигнатура не поддерживается; файл не изменён",
                "свежую версию",
            ),
            ("Локальный UDP-порт 53 недоступен", "AdGuard"),
            (
                "Повреждены границы блока hosts; файл сохранён",
                "резервную копию",
            ),
            (
                "Атомарная замена hosts не удалась: Отказано в доступе.",
                if cfg!(windows) {
                    "drivers\\etc\\hosts"
                } else {
                    "/etc/hosts"
                },
            ),
            ("Нет проверенного маршрута для daily", "серверы Google"),
            (crate::net::rank::DOH_UNREACHABLE, "другой сети"),
            ("Секция за пределами файла", "переустановите Antigravity"),
            ("Некорректное смещение секции", "переустановите Antigravity"),
            ("invalid_section", "переустановите Antigravity"),
        ] {
            assert!(advice_for(cause).unwrap().contains(expected), "{cause}");
        }
        // The cause already says what to do: no second instruction.
        assert_eq!(
            advice_for("Закройте Antigravity перед изменением файлов"),
            None
        );
        assert_eq!(advice_for("что-то неожиданное"), Some(ADVICE_DIAGNOSTICS));
    }
}

/// One line per file under its step. Files with nothing to change are not
/// listed: the user cannot act on them.
fn print_patch_result(
    t: &FoundTarget,
    result: Result<crate::core::patcher::PatchOutcome, String>,
) -> bool {
    use crate::core::patcher::PatchOutcome;
    let label = component_name(t.kind);
    match result {
        Ok(PatchOutcome::NotApplicable) => true,
        Ok(outcome) => {
            let status = match outcome {
                PatchOutcome::Restored | PatchOutcome::AlreadyStock => "возвращён к исходному",
                PatchOutcome::SupersededByUpdate => {
                    "обновлён новой версией; старая запись отката архивирована"
                }
                _ => "настроен",
            };
            println!(
                "      {} {label} {}",
                mark(Tone::Ok),
                paint(Tone::Muted, &format!("— {status}"))
            );
            true
        }
        Err(error) => {
            print_problem(
                6,
                &format!("{label}: файл не изменён"),
                &format!("{error} — {}", t.path.display()),
                None,
            );
            #[cfg(target_os = "macos")]
            if app_management_blocked(&t.path, &error)
                && !error.starts_with("Защита «Управление приложениями»")
            {
                print_app_management_hint();
            }
            false
        }
    }
}

/// macOS may refuse to open an app whose bundle files were changed. No trial
/// launch is made: the user decides and can undo the change with item 6.
#[cfg(target_os = "macos")]
fn app_bundle_changed(
    results: &[(
        FoundTarget,
        Result<crate::core::patcher::PatchOutcome, String>,
    )],
) -> bool {
    results.iter().any(|(target, result)| {
        matches!(result, Ok(crate::core::patcher::PatchOutcome::Changed(_)))
            && crate::system::macos_app::bundle(&target.path).is_some()
    })
}

/// Runs `action` on every file under one step and lists the results below it.
fn run_file_step(
    steps: &Steps,
    (running, done): (&str, &str),
    targets: Vec<FoundTarget>,
    action: fn(&FoundTarget) -> Result<crate::core::patcher::PatchOutcome, String>,
    mut attempt: Option<&mut AttemptRecorder>,
) -> bool {
    let progress = Progress::new();
    progress.stage(steps, running, done);
    let results: Vec<_> = targets
        .into_iter()
        .map(|target| {
            let result = action(&target);
            (target, result)
        })
        .collect();
    // Changed JS needs cache invalidation even when another file failed.
    let cache = clear_ide_v8_caches();
    progress.finish(results.iter().all(|(_, result)| result.is_ok()) && cache.is_ok());
    drop(progress);
    #[cfg(target_os = "macos")]
    let bundle_changed = app_bundle_changed(&results);
    let mut ok = true;
    for (target, result) in results {
        if let Err(error) = &result {
            if let Some(recorder) = attempt.as_deref_mut() {
                recorder.record_error("patch_files", error, Some(target.kind), Some(&target.path));
            }
        }
        ok &= print_patch_result(&target, result);
    }
    #[cfg(target_os = "macos")]
    if bundle_changed {
        println!(
            "      {}",
            paint(
                Tone::Muted,
                "Если macOS сообщит, что Antigravity «повреждено» и его нельзя открыть, выберите пункт 6 — исходные файлы вернутся."
            )
        );
    }
    if let Err(error) = cache {
        if let Some(recorder) = attempt {
            recorder.record_error("clear_cache", &error, None, None);
        }
        print_problem(6, "Не удалось очистить кэш Antigravity", &error, None);
        ok = false;
    }
    ok
}

#[cfg(target_os = "macos")]
fn print_app_management_hint() {
    let app = crate::system::macos_shutdown::launching_app_name().map_or_else(
        || "приложение, из которого запустили утилиту (Терминал, iTerm или другое)".into(),
        |name| format!("«{name}»"),
    );
    for line in [
        "Закройте Antigravity.",
        "Откройте Системные настройки → Конфиденциальность и безопасность → Управление приложениями.",
        &format!("Включите {app}, полностью закройте его (⌘Q) и запустите утилиту снова."),
    ] {
        eprintln!("        {}", paint(Tone::Warn, line));
    }
}

/// App Management denies writes inside signed bundles with EPERM, even to root;
/// a missing Unix permission is EACCES (os error 13) and needs no such hint.
#[cfg(any(target_os = "macos", test))]
fn app_management_blocked(path: &Path, error: &str) -> bool {
    error.contains("(os error 1)")
        && path
            .ancestors()
            .any(|dir| dir.extension().is_some_and(|ext| ext == "app"))
}

#[cfg(test)]
mod app_management_tests {
    use super::app_management_blocked;
    use std::path::Path;

    #[test]
    fn only_eperm_inside_an_app_bundle_explains_app_management() {
        let bundled =
            Path::new("/Applications/Antigravity.app/Contents/Resources/bin/language_server");
        let eperm = "Operation not permitted (os error 1) at path \"/Applications/Antigravity.app/Contents/Resources/bin/.tmpvbl0fy\"";
        assert!(app_management_blocked(bundled, eperm));
        assert!(!app_management_blocked(
            bundled,
            "Permission denied (os error 13)"
        ));
        assert!(!app_management_blocked(
            bundled,
            "Version not supported (os error 10)"
        ));
        assert!(!app_management_blocked(
            Path::new("/usr/local/bin/agy"),
            eperm
        ));
    }
}
fn patch_root(root: &Path, attempt: &mut AttemptRecorder) -> bool {
    if let Err(error) = recover_targets_in_path(root) {
        attempt.record_error("recover", &error, None, Some(root));
        operation_error("Не удалось восстановить прерванную запись", &error);
        return false;
    }
    let targets = find_targets_in_path(root);
    if targets.is_empty() {
        attempt.record_reason("discover", "no_targets");
        print_problem(
            2,
            "Файлы Antigravity не найдены",
            &format!("в папке {} нет файлов Antigravity", display_path(root)),
            Some("проверьте путь к установке."),
        );
        return false;
    }
    patch_targets(targets, &Steps::unnumbered(), Some(attempt)).succeeded()
}

const FILES_STEP: (&str, &str) = ("Настраиваем файлы Antigravity", "Файлы Antigravity");

fn patch_targets(
    targets: Vec<FoundTarget>,
    steps: &Steps,
    mut attempt: Option<&mut AttemptRecorder>,
) -> FileSetupOutcome {
    #[cfg(target_os = "macos")]
    for target in &targets {
        if let Err(error) = crate::system::macos_app::check_unapproved_quarantine(&target.path) {
            if let Some(recorder) = attempt.as_deref_mut() {
                recorder.record_error("quarantine", &error, Some(target.kind), Some(&target.path));
            }
            print_problem(2, "Antigravity ещё не одобрен в macOS", &error, None);
            return FileSetupOutcome::Stopped;
        }
    }
    let paths: Vec<_> = targets.iter().map(|target| target.path.clone()).collect();
    if !ensure_application_closed(&paths, "настроить файлы", attempt.as_deref_mut()) {
        return FileSetupOutcome::Stopped;
    }
    FileSetupOutcome::Completed(run_file_step(
        steps,
        FILES_STEP,
        targets,
        patch_target,
        attempt,
    ))
}
fn apply_endpoints() -> Result<(), String> {
    let mut errors = Vec::new();
    for note in crate::core::endpoint::apply_all() {
        match note {
            Ok(msg) => crate::net::relay::log_event(&msg),
            Err(e) => {
                errors.push(e);
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetupStatus {
    Complete,
    Limited,
    Failed,
}

impl SetupStatus {
    fn succeeded(self) -> bool {
        self != Self::Failed
    }
}

/// What the final screen tells the user besides the verdict.
#[derive(Default)]
struct Summary {
    next: Option<&'static str>,
    notes: Vec<String>,
    model_check_note: bool,
}

fn stage_titles(stage: SetupStage) -> (&'static str, &'static str) {
    match stage {
        SetupStage::Connection => (
            "Проверяем связь с серверами Google",
            "Связь с серверами Google",
        ),
        SetupStage::Service => ("Запускаем фоновую службу", "Фоновая служба"),
        SetupStage::Saving => ("Сохраняем настройки системы", "Настройки системы"),
    }
}

fn configure_network(steps: &Steps) -> Result<NetworkSetup, String> {
    let progress = Progress::new();
    let result = apply_dns_rules(&mut |event| {
        let message = match event {
            SetupProgress::Stage(stage) => {
                let (running, done) = stage_titles(stage);
                progress.stage(steps, running, done);
                running
            }
            SetupProgress::Working(message) => {
                progress.working(message);
                message
            }
            SetupProgress::Detail(message) => {
                progress.detail(message);
                message
            }
        };
        crate::net::relay::log_event(message);
    });
    progress.finish(result.is_ok());
    result
}

fn apply_connection(
    steps: &Steps,
    summary: &mut Summary,
    attempt: &mut AttemptRecorder,
) -> SetupStatus {
    let mut failed_step = "network";
    let result = configure_connection_with(
        || configure_network(steps),
        || {
            failed_step = "endpoints";
            apply_endpoints()
        },
    );
    match result {
        Ok(setup) => network_result(&setup, summary),
        Err(error) => {
            attempt.record_error(failed_step, &error, None, None);
            operation_error("Подключение не настроено", &error);
            SetupStatus::Failed
        }
    }
}
fn patch_installations(steps: &Steps, attempt: &mut AttemptRecorder) -> FileSetupOutcome {
    if let Err(error) = recover_installations() {
        attempt.record_error("recover", &error, None, None);
        operation_error("Не удалось восстановить прерванную запись", &error);
        return FileSetupOutcome::Stopped;
    }
    let installs = find_installations();
    if installs.is_empty() {
        attempt.record_reason("discover", "no_installations");
        print_problem(
            2,
            "Antigravity не найден",
            "утилита не нашла установку в стандартных папках",
            Some("если Antigravity установлен, укажите путь к нему в пункте 4."),
        );
        return FileSetupOutcome::Stopped;
    }
    let targets = find_installation_targets(&installs);
    if targets.is_empty() {
        attempt.record_reason("discover", "no_targets");
        print_problem(
            2,
            "Файлы Antigravity не найдены",
            "в найденных папках нет файлов, которые нужно настроить",
            Some("укажите путь к установке Antigravity в пункте 4."),
        );
        return FileSetupOutcome::Stopped;
    }
    let dup_cli_warning = crate::core::patcher::duplicate_cli_warning(&targets);
    let outcome = patch_targets(targets, steps, Some(attempt));
    if outcome != FileSetupOutcome::Stopped {
        if let Some(warning) = dup_cli_warning {
            crate::net::relay::log_event(&warning);
            println!("  {} {warning}", mark(Tone::Warn));
        }
    }
    outcome
}
fn show_result(ok: bool) {
    if ok {
        println!(
            "\n  {} Перезапустите Antigravity, чтобы изменения вступили в силу.",
            style::status(Tone::Ok, "Готово.")
        );
    } else {
        eprintln!(
            "\n  {} Причина и что сделать — в строках с ✗ выше.",
            style::status(Tone::Error, "Не всё получилось.")
        );
        print_error_details();
    }
}

/// Network facts become notes in plain words; technical details go to the log.
fn network_result(setup: &NetworkSetup, summary: &mut Summary) -> SetupStatus {
    crate::net::relay::log_event(&setup.message);
    if setup.system_routes {
        #[cfg(windows)]
        crate::net::relay::log_event("Используются системные маршруты Windows");
        #[cfg(target_os = "macos")]
        crate::net::relay::log_event("Используются системные маршруты macOS");
        #[cfg(not(any(windows, target_os = "macos")))]
        crate::net::relay::log_event("Используются системные маршруты ОС");
    }
    if !setup.local_relay_running && !setup.hosts_fallback {
        summary.notes.push(
            "Фоновая служба не запустилась, поэтому используются запасные серверы адресов. \
             Если Antigravity будет работать с перебоями, включите обход ещё раз."
                .into(),
        );
    }
    if setup.primary_skipped {
        summary.notes.push(
            "Основной сервер Antigravity недоступен из вашей сети, поэтому Antigravity \
             переключён на резервный сервер Google. Так и должно быть."
                .into(),
        );
        for hint in crate::core::endpoint::primary_skip_hints() {
            crate::net::relay::log_event(&hint);
            summary.notes.push(hint);
        }
    }
    if setup.hosts_write_blocked {
        summary.notes.push(
            "Файл C:\\Windows\\System32\\drivers\\etc\\hosts защищён от записи (антивирус или права). \
             Обход работает через системный DNS (NRPT); при включении VPN может понадобиться добавить hosts в исключения антивируса."
                .into(),
        );
    }
    if setup.browser_dns_confirmed {
        summary.notes.push(BROWSER_MAY_NEED_DOH_OFF.into());
        if setup.hosts_write_blocked {
            SetupStatus::Limited
        } else {
            SetupStatus::Complete
        }
    } else {
        summary.notes.push(BROWSER_UNCHECKED.into());
        SetupStatus::Limited
    }
}

const BROWSER_UNCHECKED: &str =
    "Веб-версии Gemini и AI Studio могут не работать. На Antigravity это не влияет.";

const BROWSER_MAY_NEED_DOH_OFF: &str =
    "Веб-версии Gemini и AI Studio могут не работать, если в браузере включён «Безопасный DNS» (DoH); приложение Gemini Desktop не поддерживается.";

#[cfg(windows)]
const BROWSER_VPN: &str =
    "Веб-версии Gemini и AI Studio могут не работать: во время настройки был \
     включён VPN. Если они не открываются в браузере, отключите VPN и включите обход ещё раз. \
     На Antigravity это не влияет.";

#[cfg(windows)]
const BROWSER_FOLLOWS_VPN: &str =
    "Пока включён VPN, веб-версии Gemini и AI Studio открываются через него. Когда вы \
     отключите VPN, утилита сама включит для них обход, перезапускать её не нужно. \
     На Antigravity это не влияет.";

#[cfg(windows)]
fn apply_connection_and_launch(
    steps: &Steps,
    summary: &mut Summary,
    attempt: &mut AttemptRecorder,
) -> SetupStatus {
    use crate::net::windows_connect;
    use crate::system::windows_connect_launch::{
        launch_desktop, remove_retired_browser_profile, DesktopLaunch,
    };

    remove_retired_browser_profile();
    let mut failed_step = "network";
    let setup = configure_connection_with(
        || configure_network(steps),
        || {
            failed_step = "endpoints";
            apply_endpoints()
        },
    );
    let browser_dns = setup
        .as_ref()
        .is_ok_and(|setup| setup.browser_dns_confirmed);
    let vpn = windows_connect::vpn_present();
    let try_app = setup.is_ok() || windows_connect::fallback_available();
    match &setup {
        Ok(setup) => {
            network_result(setup, summary);
        }
        Err(error) if try_app => {
            attempt.record_error(failed_step, error, None, None);
            crate::net::relay::log_event(&format!("Настройка DNS: {error}"));
            summary.notes.push(
                "Обычная настройка не удалась из-за VPN, поэтому используется резервный канал."
                    .into(),
            );
        }
        Err(error) => {
            attempt.record_error(failed_step, error, None, None);
            operation_error("Подключение не настроено", error);
            return SetupStatus::Failed;
        }
    };
    // The VPN blocked the local DNS service: the service itself moves the web
    // versions to the bypass once the VPN is off (net::web_rules).
    let follows_vpn = vpn && setup.as_ref().is_ok_and(|setup| !setup.local_relay_running);
    if !browser_dns && vpn {
        // With a VPN the reason is known: say it instead of the generic note.
        summary.notes.retain(|note| note != BROWSER_UNCHECKED);
        summary.notes.push(
            if follows_vpn {
                BROWSER_FOLLOWS_VPN
            } else {
                BROWSER_VPN
            }
            .into(),
        );
    }
    let progress = Progress::new();
    progress.stage(steps, "Запускаем Antigravity", "Antigravity запущен");
    let antigravity_ok = if try_app {
        match launch_desktop() {
            Ok(DesktopLaunch::Started | DesktopLaunch::AlreadyRunning) => {
                summary.next = Some(
                    "Antigravity открыт. Войдите в аккаунт Google и отправьте короткий запрос, чтобы проверить работу.",
                );
                true
            }
            Ok(DesktopLaunch::NotInstalled) => {
                if let Err(error) = &setup {
                    progress.finish(false);
                    drop(progress);
                    operation_error("Для резервного канала нужен Antigravity App или IDE", error);
                    return SetupStatus::Failed;
                }
                true
            }
            Ok(DesktopLaunch::ElevatedSession(reason)) | Err(reason) => {
                crate::net::relay::log_event(&format!("Запуск CONNECT не выполнен: {reason}"));
                summary.notes.push(format!(
                    "Не удалось запустить Antigravity через резервный канал: {reason}"
                ));
                false
            }
        }
    } else {
        false
    };
    progress.finish(antigravity_ok);
    drop(progress);
    let hosts_blocked = setup.as_ref().is_ok_and(|setup| setup.hosts_write_blocked);
    if setup.is_ok() && antigravity_ok && !hosts_blocked && (browser_dns || follows_vpn) {
        SetupStatus::Complete
    } else if setup.is_ok() || antigravity_ok {
        SetupStatus::Limited
    } else {
        SetupStatus::Failed
    }
}

/// The verdict titles of one operation: complete, limited, failed.
type Verdicts = (&'static str, &'static str, &'static str);

const UNLOCK_VERDICTS: Verdicts = (
    "Готово — сетевой транспорт настроен",
    "Сетевой транспорт настроен, но есть замечания",
    "Обход не включён",
);

fn finish_setup(status: SetupStatus, started: Instant, verdicts: Verdicts, summary: &Summary) {
    let (tone, title) = match status {
        SetupStatus::Complete => (Tone::Ok, verdicts.0),
        SetupStatus::Limited => (Tone::Warn, verdicts.1),
        SetupStatus::Failed => (Tone::Error, verdicts.2),
    };
    let seconds = started.elapsed().as_secs();
    let time = format!("{}:{:02}", seconds / 60, seconds % 60);
    let headline = style::bold(&style::status(tone, title));
    let padding =
        style::width().saturating_sub(style::visible_width(&headline) + time.chars().count());
    println!("\n{}", style::rule());
    println!(
        "  {headline}{}{}",
        " ".repeat(padding),
        paint(Tone::Muted, &time)
    );
    println!("{}", style::rule());
    match (status, summary.next) {
        (SetupStatus::Failed, _) => {
            println!("  Причина и что сделать — в строке с ✗ выше.");
        }
        (_, next) => {
            println!(
                "  {} {}",
                paint(Tone::Accent, "Что дальше:"),
                next.unwrap_or("перезапустите Antigravity и войдите в аккаунт Google.")
            );
            if summary.model_check_note {
                println!(
                    "  {} Сетевой транспорт настроен; доступ к модели проверяется реальным запросом в Antigravity.",
                    paint(Tone::Muted, "Важно:")
                );
            }
        }
    }
    if !summary.notes.is_empty() {
        println!("\n  Обратите внимание:");
        for note in &summary.notes {
            println!("    {} {note}", style::BULLET);
        }
    }
    if status != SetupStatus::Complete {
        println!();
        print_error_details();
    }
}

pub fn handle_unlock_all() -> bool {
    let started = Instant::now();
    let mut attempt = AttemptRecorder::start(Operation::Unlock);
    clear_screen();
    banner();
    style::screen_title("ВКЛЮЧЕНИЕ ОБХОДА");
    let mut summary = Summary {
        model_check_note: true,
        ..Summary::default()
    };
    if !check_vpn_before_setup(&mut attempt) {
        attempt.finish(AttemptOutcome::Failed);
        finish_setup(SetupStatus::Failed, started, UNLOCK_VERDICTS, &summary);
        pause();
        return false;
    }
    #[cfg(windows)]
    let launch = crate::system::env::args().nth(1).is_none();
    #[cfg(not(windows))]
    let launch = false;
    let steps = Steps::new(if launch { 5 } else { 4 });
    let mut status = SetupStatus::Failed;
    let files_outcome = patch_installations(&steps, &mut attempt);
    let outcome = continue_setup(files_outcome, || {
        #[cfg(windows)]
        if launch {
            status = apply_connection_and_launch(&steps, &mut summary, &mut attempt);
            return status.succeeded();
        }
        status = apply_connection(&steps, &mut summary, &mut attempt);
        status.succeeded()
    });
    let ok = outcome.succeeded();
    if !ok && status.succeeded() {
        status = SetupStatus::Limited;
        summary.notes.insert(
            0,
            "Не все файлы Antigravity удалось настроить — подробности выше.".into(),
        );
    }
    let attempt_outcome = if files_outcome == FileSetupOutcome::Stopped {
        AttemptOutcome::Stopped
    } else {
        match status {
            SetupStatus::Complete => AttemptOutcome::Complete,
            SetupStatus::Limited => AttemptOutcome::Limited,
            SetupStatus::Failed => AttemptOutcome::Failed,
        }
    };
    attempt.finish(attempt_outcome);
    finish_setup(status, started, UNLOCK_VERDICTS, &summary);
    pause();
    ok
}
pub fn handle_patch_files_only() -> bool {
    let mut attempt = AttemptRecorder::start(Operation::PatchFiles);
    let ok = if let Some(path) = crate::system::env::args().nth(2) {
        patch_root(&expand_env_vars(&path), &mut attempt)
    } else {
        patch_installations(&Steps::unnumbered(), &mut attempt).succeeded()
    };
    attempt.finish(if ok {
        AttemptOutcome::Complete
    } else {
        AttemptOutcome::Failed
    });
    show_result(ok);
    pause();
    ok
}
pub fn handle_dns_only() -> bool {
    const VERDICTS: Verdicts = (
        "Готово — сетевой транспорт настроен",
        "Сетевой транспорт настроен, но есть замечания",
        "Подключение не настроено",
    );
    let started = Instant::now();
    let mut attempt = AttemptRecorder::start(Operation::Dns);
    let mut summary = Summary {
        model_check_note: true,
        ..Summary::default()
    };
    if !check_vpn_before_setup(&mut attempt) {
        attempt.finish(AttemptOutcome::Failed);
        finish_setup(SetupStatus::Failed, started, VERDICTS, &summary);
        pause();
        return false;
    }
    summary.next = Some("перезапустите Antigravity, чтобы он подхватил новые настройки.");
    let status = apply_connection(&Steps::new(3), &mut summary, &mut attempt);
    attempt.finish(match status {
        SetupStatus::Complete => AttemptOutcome::Complete,
        SetupStatus::Limited => AttemptOutcome::Limited,
        SetupStatus::Failed => AttemptOutcome::Failed,
    });
    finish_setup(status, started, VERDICTS, &summary);
    pause();
    status.succeeded()
}

fn check_vpn_before_setup(attempt: &mut AttemptRecorder) -> bool {
    #[cfg(windows)]
    let vpn_active = crate::net::windows_connect::vpn_present();
    #[cfg(not(windows))]
    let vpn_active = crate::net::egress::detect().is_some_and(|egress| egress.vpn_active);
    if vpn_active {
        println!(
            "  {} Включён VPN. Он может помешать настройке.",
            mark(Tone::Warn)
        );
        println!("    Если VPN сейчас не нужен, лучше временно его отключить.\n");
    }
    let zapret = crate::net::compatibility::detect_zapret();
    if zapret.detected() {
        println!(
            "  {} Обнаружен запущенный zapret (winws.exe): при обрывах TLS/EOF добавьте домены Google AI в исключения zapret.\n",
            mark(Tone::Warn)
        );
    }
    let dead_proxies = crate::net::compatibility::detect_dead_local_proxies();
    if !dead_proxies.is_empty() {
        println!(
            "  {} Обнаружены неработающие локальные прокси (могут ломать подключение Antigravity):",
            mark(Tone::Warn)
        );
        for item in &dead_proxies {
            println!("    {} {}", style::BULLET, item.ui_description());
        }
        let has_cleanable = dead_proxies
            .iter()
            .any(|item| item.source != crate::net::compatibility::ProxySettingSource::ProcessEnv);
        if has_cleanable && crate::system::env::args().len() <= 1 {
            println!();
            style::menu_item(
                "1",
                "Отключить/удалить неработающие прокси (с резервной копией)",
                Tone::Ok,
            );
            style::menu_item("0", "Оставить как есть и продолжить настройку", Tone::Plain);
            println!();
            if choose(&["1", "0"]) == "1" {
                match crate::net::compatibility::cleanup_dead_local_proxies(&dead_proxies) {
                    Ok(result) => {
                        for line in &result.cleaned {
                            println!("  {} {line}", mark(Tone::Ok));
                        }
                        for line in &result.skipped {
                            println!("  {} {line}", mark(Tone::Muted));
                        }
                        if let Some(backup) = &result.backup_path {
                            println!(
                                "  {} Резервная копия настроек прокси: {}",
                                mark(Tone::Muted),
                                display_path(backup)
                            );
                        }
                    }
                    Err(error) => {
                        operation_error("Не удалось очистить неработающие прокси", &error);
                    }
                }
            }
        }
        println!();
    }
    match crate::net::preflight() {
        Ok(()) => true,
        Err(message) => {
            attempt.record_error("preflight", &message, None, None);
            crate::net::relay::log_event(&message);
            print_problem(2, "Включение обхода приостановлено", &message, None);
            false
        }
    }
}
pub fn handle_manual_path() {
    use crate::core::install_paths;
    if install_paths::saved().is_empty() {
        add_manual_path();
        return;
    }
    loop {
        let saved = install_paths::saved();
        if saved.is_empty() {
            return;
        }
        clear_screen();
        banner();
        style::screen_title("ПУТИ К ANTIGRAVITY");
        println!("  Сохранённые пути:");
        for (index, path) in saved.iter().enumerate() {
            let note = if path.exists() {
                ""
            } else {
                "  (нет на диске)"
            };
            println!(
                "    {}. {}{}",
                index + 1,
                display_path(path),
                paint(Tone::Muted, note)
            );
        }
        println!();
        style::menu_item("1", "Добавить путь", Tone::Ok);
        style::menu_item("2", "Убрать сохранённый путь", Tone::Error);
        println!();
        style::menu_item("0", "Назад", Tone::Plain);
        println!();
        match prompt("  Выберите действие [0-2]: ").as_str() {
            "1" => {
                add_manual_path();
                return;
            }
            "2" => remove_manual_path(&saved),
            "0" | "" => return,
            _ => {
                println!("  {}", paint(Tone::Error, "Неверный выбор."));
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
        }
    }
}

fn add_manual_path() {
    use crate::core::install_paths;
    let input = prompt("Путь к папке или файлу Antigravity (Enter — отмена): ");
    if input.is_empty() {
        return;
    }
    let path = expand_env_vars(input.trim_matches('"'));
    let (root, targets) = match install_paths::inspect(&path) {
        Ok(found) => found,
        Err(error) => {
            operation_error("Не удалось добавить путь к Antigravity", &error);
            pause();
            return;
        }
    };
    println!("\n  Найдено в {}:", display_path(&root));
    print_found_targets(&root, &targets);
    println!();
    style::menu_item("1", "Сохранить путь и настроить эти файлы", Tone::Ok);
    style::menu_item("0", "Отмена — ничего не сохранять", Tone::Plain);
    println!();
    if choose(&["1", "0"]) != "1" {
        println!("  Путь не сохранён.");
        pause();
        return;
    }
    if let Err(error) = install_paths::save(&root) {
        operation_error("Не удалось сохранить путь", &error);
        pause();
        return;
    }
    println!(
        "  Путь сохранён, пункты [1] и [6] будут его учитывать: {}",
        display_path(&root)
    );
    show_result(patch_targets(targets, &Steps::unnumbered(), None).succeeded());
    pause();
}

fn remove_manual_path(saved: &[std::path::PathBuf]) {
    use crate::core::detector::found_automatically;
    use crate::core::patcher::{check_target_state, BinaryState};
    let choice = prompt(&format!(
        "Номер пути, который убрать [1-{}], Enter — отмена: ",
        saved.len()
    ));
    let Some(root) = choice
        .parse::<usize>()
        .ok()
        .and_then(|number| saved.get(number.checked_sub(1)?))
    else {
        if !choice.is_empty() {
            println!("  Нет пути с таким номером.");
            pause();
        }
        return;
    };
    // Without the saved path, rollback no longer finds files that only it
    // pointed to; offer to restore them first.
    let automatic = root.exists() && found_automatically(root);
    if root.exists() && !automatic {
        if let Err(error) = recover_targets_in_path(root) {
            operation_error("Не удалось восстановить прерванную запись", &error);
            pause();
            return;
        }
        let patched: Vec<_> = find_targets_in_path(root)
            .into_iter()
            .filter(|target| {
                matches!(
                    check_target_state(target),
                    BinaryState::Patched | BinaryState::PartiallyPatched
                )
            })
            .collect();
        if !patched.is_empty() {
            println!("\n  В {} есть настроенные файлы:", display_path(root));
            print_found_targets(root, &patched);
            println!("  Без сохранённого пути пункт [6] их не найдёт.\n");
            style::menu_item("1", "Вернуть исходные файлы и убрать путь", Tone::Ok);
            style::menu_item(
                "2",
                "Только убрать путь — файлы останутся настроенными",
                Tone::Plain,
            );
            style::menu_item("0", "Отмена", Tone::Plain);
            println!();
            match choose(&["1", "2", "0"]) {
                "1" => {
                    if !restore_targets(patched) {
                        eprintln!("\n  Путь не убран: сначала нужно вернуть исходные файлы.");
                        pause();
                        return;
                    }
                }
                "2" => {}
                _ => return,
            }
        }
    }
    match crate::core::install_paths::forget(root) {
        Ok(_) => println!("  {} Путь убран: {}", mark(Tone::Ok), display_path(root)),
        Err(error) => operation_error("Не удалось убрать путь", &error),
    }
    if automatic {
        println!("  Эта установка находится и без сохранённого пути: статус и пункты [1] и [6] по-прежнему её учитывают.");
    }
    pause();
}

/// Restores the given files after the application is closed.
fn restore_targets(targets: Vec<FoundTarget>) -> bool {
    let paths: Vec<_> = targets.iter().map(|target| target.path.clone()).collect();
    if !ensure_application_closed(&paths, "вернуть исходные файлы", None) {
        return false;
    }
    run_file_step(
        &Steps::unnumbered(),
        RESTORE_STEP,
        targets,
        restore_target,
        None,
    )
}

fn print_found_targets(root: &Path, targets: &[FoundTarget]) {
    use crate::core::patcher::{check_target_state, BinaryState};
    for target in targets {
        let file = target
            .path
            .strip_prefix(root)
            .ok()
            .filter(|relative| !relative.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(&target.name));
        let state = match check_target_state(target) {
            BinaryState::Patched => "настроено",
            BinaryState::Stock => "не настроено",
            BinaryState::PartiallyPatched => "настроено частично",
            BinaryState::Unknown => "версия не распознана",
        };
        println!(
            "    {} {} — {} {}",
            style::BULLET,
            component_name(target.kind),
            file.display(),
            paint(Tone::Muted, &format!("({state})"))
        );
    }
}

fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

fn component_name(kind: crate::core::detector::TargetKind) -> &'static str {
    use crate::core::detector::TargetKind;
    match kind {
        TargetKind::LanguageServer => "Antigravity",
        TargetKind::IdeMainJs | TargetKind::IdeAsar => "Antigravity IDE",
        TargetKind::AgyCli => "Antigravity CLI",
    }
}

/// Asks until one of `options` is entered.
fn choose(options: &[&'static str]) -> &'static str {
    loop {
        let answer = prompt(&format!(
            "  Введите {} и нажмите Enter: ",
            options.join(", ")
        ));
        if let Some(option) = options.iter().find(|option| **option == answer) {
            return option;
        }
    }
}
/// "Antigravity (12 процессов), служебный процесс Antigravity": open programs
/// by name, each process once. PIDs only help support; they go to the log.
fn describe_holders(holders: &[String]) -> String {
    let mut programs: Vec<(String, std::collections::BTreeSet<String>)> = Vec::new();
    for holder in holders {
        let (name, pid) = holder
            .rsplit_once(" (PID ")
            .map(|(name, pid)| (name, pid.trim_end_matches(')')))
            .unwrap_or((holder.as_str(), holder.as_str()));
        let program = program_name(name);
        match programs.iter_mut().find(|(known, _)| *known == program) {
            Some((_, pids)) => {
                pids.insert(pid.to_owned());
            }
            None => programs.push((program, [pid.to_owned()].into())),
        }
    }
    programs
        .into_iter()
        .map(|(program, pids)| match pids.len() {
            1 => program,
            count => format!("{program} ({count} {})", processes_word(count)),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn program_name(executable: &str) -> String {
    let name = executable
        .strip_suffix(".exe")
        .or_else(|| executable.strip_suffix(".EXE"))
        .unwrap_or(executable);
    let lower = name.to_lowercase();
    if lower.starts_with("language_server") {
        "служебный процесс Antigravity".into()
    } else if (lower != "antigravity" && crate::core::detector::is_agy_cli_name(&lower))
        || lower.contains("antigravity-cli")
    {
        "Antigravity CLI".into()
    } else if lower.contains("antigravity") && lower.contains("ide") {
        "Antigravity IDE".into()
    } else if lower.starts_with("antigravity") {
        "Antigravity".into()
    } else {
        name.to_owned()
    }
}

fn processes_word(count: usize) -> &'static str {
    style::plural(count as u64, ["процесс", "процесса", "процессов"])
}

#[cfg(test)]
mod holder_tests {
    use super::{describe_holders, processes_word};

    #[test]
    fn processes_are_grouped_by_program_without_pids() {
        let mut holders = vec!["Antigravity (PID 17752)".to_string()];
        for pid in [
            11744, 13344, 17752, 20256, 20584, 26420, 29872, 31588, 35268, 5964, 6628,
        ] {
            holders.push(format!("Antigravity.exe (PID {pid})"));
        }
        holders.push("language_server.exe (PID 38816)".into());
        assert_eq!(
            describe_holders(&holders),
            "Antigravity (11 процессов), служебный процесс Antigravity"
        );
        assert_eq!(
            describe_holders(&[
                "Antigravity IDE.exe (PID 1)".into(),
                "agy.exe (PID 2)".into(),
                "agy.exe (PID 3)".into(),
                "agy-desktop-rtc (PID 5)".into(),
                "Code.exe (PID 4)".into(),
            ]),
            "Antigravity IDE, Antigravity CLI (2 процесса), agy-desktop-rtc, Code"
        );
        assert_eq!(
            [1, 2, 5, 11, 21, 22, 112].map(processes_word),
            [
                "процесс",
                "процесса",
                "процессов",
                "процессов",
                "процесс",
                "процесса",
                "процессов"
            ]
        );
    }
}

fn ensure_application_closed(
    paths: &[std::path::PathBuf],
    action: &str,
    mut attempt: Option<&mut AttemptRecorder>,
) -> bool {
    let running = crate::system::file_lock::running_applications(paths).and_then(|mut running| {
        running.extend(crate::system::file_lock::holders(paths)?);
        running.sort();
        running.dedup();
        Ok(running)
    });
    match running {
        Ok(holders) if !holders.is_empty() => {
            crate::net::relay::log_event(&format!(
                "Открытые процессы Antigravity: {}",
                holders.join(", ")
            ));
            println!(
                "  {}",
                style::status(Tone::Warn, "Antigravity сейчас открыт")
            );
            println!("    Чтобы изменить его файлы, его нужно закрыть.");
            println!(
                "    {}",
                paint(
                    Tone::Muted,
                    &format!("Открыто: {}", describe_holders(&holders))
                )
            );
            println!("    Несохранённые изменения будут потеряны — сохраните работу.\n");
            if crate::system::env::args().len() > 1 {
                if let Some(recorder) = attempt.as_deref_mut() {
                    recorder.record_reason("close_app", "application_open");
                }
                print_problem(
                    2,
                    "Antigravity открыт",
                    "",
                    Some("закройте Antigravity и повторите команду."),
                );
                return false;
            }
            #[cfg(any(windows, unix))]
            style::menu_item("1", &format!("Закрыть Antigravity и {action}"), Tone::Ok);
            #[cfg(not(any(windows, unix)))]
            style::menu_item("1", &format!("Я закрыл Antigravity — {action}"), Tone::Ok);
            style::menu_item("0", "Отмена", Tone::Plain);
            println!();
            if choose(&["1", "0"]) == "0" {
                if let Some(recorder) = attempt.as_deref_mut() {
                    recorder.record_reason("close_app", "user_cancelled");
                }
                println!("  Отменено, ничего не изменено.");
                return false;
            }
            println!();
            let closed = {
                let progress = Progress::new();
                #[cfg(any(windows, unix))]
                progress.working("Закрываем Antigravity");
                #[cfg(not(any(windows, unix)))]
                progress.working("Проверяем, что Antigravity закрыт");
                crate::system::file_lock::close_application(paths)
            };
            if let Err(error) = closed {
                if let Some(recorder) = attempt.as_deref_mut() {
                    recorder.record_error("close_app", &error, None, None);
                }
                #[cfg(any(windows, unix))]
                let message = "Не удалось закрыть Antigravity";
                #[cfg(not(any(windows, unix)))]
                let message = "Antigravity ещё открыт";
                print_problem(
                    2,
                    message,
                    &error,
                    Some("закройте Antigravity вручную и повторите."),
                );
                print_error_details();
                pause();
                return false;
            }
            println!("  {} Antigravity закрыт\n", mark(Tone::Ok));
        }
        Err(error) => {
            if let Some(recorder) = attempt {
                recorder.record_error("close_app", &error, None, None);
            }
            operation_error("Не удалось проверить, закрыто ли приложение", &error);
            print_error_details();
            pause();
            return false;
        }
        _ => {}
    }
    true
}

/// Пункт [8]: установка/удаление веб-обхода Gemini и AI Studio в браузере.
/// Функция целиком опциональна и включается только этим пунктом: локальный
/// шлюз 127.0.0.1:47613 без VPN, прав администратора и без изменения
/// сетевых настроек. Повторный выбор удаляет установленное.
pub fn handle_browser_web() {
    const EXTENSION_DIR_NOTE: &str = "browser-extension";
    println!();
    if crate::net::web_gateway::is_running() {
        println!("  {}", paint(Tone::Error, "Удаление веб-обхода в браузере…"));
        let _ = crate::net::web_gateway::save_fallback(None);
        match crate::net::web_gateway::stop_detached() {
            Ok(true) => println!("  {} Веб-маршрут для браузера выключен. Сайты снова идут напрямую.", mark(Tone::Ok)),
            Ok(false) => println!("  {} Не удалось остановить шлюз; закройте процесс вручную.", mark(Tone::Error)),
            Err(error) => println!("  {} {error}", mark(Tone::Error)),
        }
        match crate::net::web_gateway::set_autostart(false) {
            Ok(()) => println!("  {} Автозапуск при входе в систему снят.", mark(Tone::Ok)),
            Err(error) => println!("  {} Автозапуск снять не удалось: {error}", mark(Tone::Error)),
        }
        pause();
        return;
    }
    println!("  {}", paint(Tone::Ok, "Установка веб-обхода в браузере: без VPN, без прав администратора,"));
    println!("  {}", paint(Tone::Ok, "и не меняет сетевые настройки системы. Antigravity работает как раньше."));
    if let Err(error) = crate::net::web_gateway::start_detached() {
        println!("  {} {error}", mark(Tone::Error));
        pause();
        return;
    }
    println!("  {} Локальный шлюз запущен: 127.0.0.1:47613", mark(Tone::Ok));
    match crate::net::web_gateway::set_autostart(true) {
        Ok(()) => println!("  {} Автозапуск включён: шлюз поднимется сам при входе в систему.", mark(Tone::Ok)),
        Err(error) => println!("  {} Автозапуск не включился: {error}. Шлюз работает до перезагрузки.", mark(Tone::Error)),
    }
    // A user proxy (v2rayN and friends) is usually a bare local SOCKS that the
    // system proxy settings do not mention; without it in the PAC the sites
    // that need it would break, which the user reports as «не работают».
    if crate::net::web_gateway::fallback_status().is_none() {
        println!();
        println!("  Ваш собственный прокси не найден в системных настройках.");
        println!("  {} — все остальные сайты пойдут напрямую, мимо него.", paint(Tone::Error, "Без него"));
        println!("  Введите адрес вашего прокси, чтобы они работали (Enter — пропустить):");
        print!("    [127.0.0.1:10808] > ");
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        let answer = answer.trim();
        let saved = if answer.is_empty() {
            crate::net::web_gateway::save_fallback(None)
        } else {
            crate::net::web_gateway::save_fallback(Some(answer))
        };
        match saved {
            Ok(()) if !answer.is_empty() => println!("  {} Остальные сайты пойдут через {}.", mark(Tone::Ok), paint(Tone::Ok, answer)),
            Ok(()) => println!("  {} Остальные сайты пойдут напрямую. Расширение можно выключить кнопкой в popup.", mark(Tone::Ok)),
            Err(error) => println!("  {} {error} — продолжаем без fallback.", mark(Tone::Error)),
        }
    }
    println!();
    println!("  {}", paint(Tone::Ok, "═══ ОДИН РАЗ: установите расширение в браузер ═══"));
    println!("  {}", paint(Tone::Accent, "Без расширения ничего не откроется — браузер не знает о шлюзе."));
    println!();
    println!("  1. Откройте в браузере страницу расширений:");
    println!("     {}  Chrome: chrome://extensions", paint(Tone::Ok, "•"));
    println!("     {}  Edge:   edge://extensions", paint(Tone::Ok, "•"));
    println!("     {}  Яндекс: browser://extensions", paint(Tone::Ok, "•"));
    println!("  2. Включите переключатель «{}» (справа вверху)", paint(Tone::Accent, "Режим разработчика"));
    println!("  3. Нажмите «{}» (слева вверху)", paint(Tone::Accent, "Загрузить распакованное расширение"));
    println!("  4. Выберите папку расширения. Распакуйте архив {} из релиза и укажите папку {} внутри:",
        paint(Tone::Ok, "browser-extension.zip"), paint(Tone::Ok, EXTENSION_DIR_NOTE));
    println!("  5. Значок «{}» в панели браузера должен стать зелёным:", paint(Tone::Ok, "AB Web"));
    println!("     «Работает: маршрут через локальный шлюз».");
    println!("  6. Откройте {} и обновите вкладку", paint(Tone::Ok, "gemini.google.com/app, aistudio.google.com"));
    println!();
    println!("  {} Firefox — о сетях на Chromium-движке, там API другие: отдельная папка",
        paint(Tone::Ok, "•"));
    println!("     {} внутри того же архива. Ставится на время сессии:", paint(Tone::Ok, "browser-extension-firefox"));
    println!("     {} → «{}» → manifest.json из этой папки. Действует до перезапуска Firefox.",
        paint(Tone::Ok, "about:debugging#/runtime/this-firefox"), paint(Tone::Accent, "Загрузить временное дополнение…"));
    println!();
    println!("  {}", paint(Tone::Accent, "Расширение ставится один раз и дальше работает само:"));
    println!("  маршрут включается автоматически, когда шлюз запущен, и выключается, когда нет.");
    println!("  Остальные сайты браузера идут через ваш системный прокси, если он настроен, иначе напрямую.");
    println!();
    println!("  {} Чтобы удалить — выберите пункт [8] ещё раз.", mark(Tone::Accent));
    println!("  VPN во время работы шлюза включать не нужно.");
    pause();
}

pub fn handle_rollback() -> bool {
    // The standalone browser gateway must not outlive the bypass: kill it first.
    let _ = crate::net::web_gateway::stop_detached();
    let started = Instant::now();
    let mut attempt = AttemptRecorder::start(Operation::Rollback);
    let explicit_root = crate::system::env::args()
        .nth(2)
        .map(|path| expand_env_vars(&path));
    let installs = if let Some(root) = &explicit_root {
        if let Err(error) = recover_targets_in_path(root) {
            attempt.record_error("recover", &error, None, Some(root));
            attempt.finish(AttemptOutcome::Failed);
            operation_error("Не удалось восстановить прерванную запись", &error);
            return false;
        }
        vec![root.clone()]
    } else {
        if let Err(error) = recover_installations() {
            attempt.record_error("recover", &error, None, None);
            attempt.finish(AttemptOutcome::Failed);
            operation_error("Не удалось восстановить прерванную запись", &error);
            return false;
        }
        find_installations()
    };
    let targets = find_installation_targets(&installs);
    let paths: Vec<_> = targets.iter().map(|target| target.path.clone()).collect();
    clear_screen();
    banner();
    style::screen_title("ОТКЛЮЧЕНИЕ ОБХОДА");
    if !ensure_application_closed(&paths, "отключить обход", Some(&mut attempt)) {
        attempt.finish(AttemptOutcome::Stopped);
        return false;
    }
    let steps = Steps::new(2);
    let mut ok = true;
    if let Some(root) = explicit_root.filter(|_| targets.is_empty()) {
        attempt.record_reason("discover", "no_targets");
        print_problem(
            2,
            "Файлы Antigravity не найдены",
            &format!("в папке {} нечего возвращать", display_path(&root)),
            Some("проверьте путь к установке."),
        );
        ok = false;
    }
    if !targets.is_empty() {
        ok &= run_file_step(
            &steps,
            RESTORE_STEP,
            targets,
            restore_target,
            Some(&mut attempt),
        );
    }
    let progress = Progress::new();
    progress.stage(&steps, "Отключаем обход в системе", "Настройки системы");
    let endpoint_errors = crate::core::endpoint::remove_all();
    if !endpoint_errors.is_empty() {
        progress.finish(false);
        drop(progress);
        for error in endpoint_errors {
            attempt.record_error("endpoints", &error, None, None);
            print_problem(6, "Не удалось вернуть настройки Antigravity", &error, None);
        }
        print_problem(
            6,
            "Подключение оставлено включённым",
            "без прежних настроек Antigravity потерял бы связь",
            Some("закройте Antigravity и выберите пункт 6 ещё раз."),
        );
        attempt.finish(AttemptOutcome::Failed);
        finish_setup(
            SetupStatus::Failed,
            started,
            ROLLBACK_VERDICTS,
            &Summary::default(),
        );
        pause();
        return false;
    }
    let mut problems = Vec::new();
    match remove_dns_rules() {
        Err(error) => {
            attempt.record_error("network", &error, None, None);
            problems.push(("Не удалось вернуть настройки подключения", error));
        }
        Ok(()) => {
            #[cfg(windows)]
            if let Err(error) = crate::net::windows_connect::disable() {
                attempt.record_error("network", &error, None, None);
                problems.push(("Не удалось отключить резервный канал", error));
            }
            #[cfg(windows)]
            crate::system::windows_connect_launch::remove_retired_browser_profile();
        }
    }
    progress.finish(problems.is_empty());
    drop(progress);
    for (message, error) in &problems {
        print_problem(6, message, error, None);
    }
    ok &= problems.is_empty();
    let mut summary = Summary {
        next: Some("можно открыть Antigravity — он работает так же, как до включения обхода."),
        notes: Vec::new(),
        model_check_note: false,
    };
    if !ok {
        summary
            .notes
            .push("Резервные копии исходных файлов сохранены — ничего не потеряно.".into());
    }
    let status = if ok {
        SetupStatus::Complete
    } else {
        SetupStatus::Failed
    };
    attempt.finish(if ok {
        AttemptOutcome::Complete
    } else {
        AttemptOutcome::Failed
    });
    finish_setup(status, started, ROLLBACK_VERDICTS, &summary);
    pause();
    ok
}

const RESTORE_STEP: (&str, &str) = ("Возвращаем исходные файлы", "Исходные файлы Antigravity");

const ROLLBACK_VERDICTS: Verdicts = (
    "Готово — обход отключён",
    "Обход отключён, но есть замечания",
    "Обход отключён не полностью",
);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConnVerdict {
    Ok,
    PrimarySkippedMuted,
    DirectGoogleLeak { ip: Option<String> },
    FakeIpWarn { ip: Option<String> },
    Ipv6Warn { ip: Option<String> },
    Error,
}

fn report_connected_ip(report: &crate::net::health::ConnReport) -> Option<std::net::IpAddr> {
    report
        .connected
        .as_deref()
        .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
        .map(|addr| addr.ip())
        .or_else(|| {
            report
                .resolved
                .iter()
                .find_map(|s| s.parse::<std::net::IpAddr>().ok())
        })
}

fn report_uses_fake_ip(report: &crate::net::health::ConnReport) -> bool {
    report_connected_ip(report).is_some_and(crate::net::egress::is_fake_ip)
        || report
            .resolved
            .iter()
            .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
            .any(crate::net::egress::is_fake_ip)
}

fn classify_conn_report(
    report: &crate::net::health::ConnReport,
    daily_active_and_healthy: bool,
) -> ConnVerdict {
    if report.error.is_some() {
        if report.host == crate::net::provider::PRIMARY_CLOUD_CODE && daily_active_and_healthy {
            return ConnVerdict::PrimarySkippedMuted;
        }
        return ConnVerdict::Error;
    }
    let ip = report_connected_ip(report).map(|addr| addr.to_string());
    if report.looks_like_google {
        return ConnVerdict::DirectGoogleLeak { ip };
    }
    if report_uses_fake_ip(report) {
        return ConnVerdict::FakeIpWarn { ip };
    }
    if report.used_ipv6 {
        return ConnVerdict::Ipv6Warn { ip };
    }
    ConnVerdict::Ok
}

fn daily_mode_active() -> bool {
    if crate::diagnostics::daily_endpoint_configured() {
        return true;
    }
    if let Ok(entries) = crate::net::hosts::owned_entries() {
        let has_daily = entries
            .iter()
            .any(|(h, _)| h.eq_ignore_ascii_case(crate::net::provider::DAILY_CLOUD_CODE));
        let has_primary = entries
            .iter()
            .any(|(h, _)| h.eq_ignore_ascii_case(crate::net::provider::PRIMARY_CLOUD_CODE));
        if has_daily && !has_primary {
            return true;
        }
    }
    false
}

fn daily_is_healthy(reports: &[crate::net::health::ConnReport]) -> bool {
    reports.iter().any(|report| {
        report.host == crate::net::provider::DAILY_CLOUD_CODE
            && report.error.is_none()
            && !report.looks_like_google
    })
}

fn model_explanation(state: crate::model_status::State) -> Option<&'static str> {
    use crate::model_status::State;
    match state {
        State::LicenseRequired => Some(
            "Это ограничение лицензии на стороне аккаунта Google (#3501), а не ошибка обхода. \
             Сетевой обход работает — проверьте подписку или войдите под другим аккаунтом; Issue создавать не нужно.",
        ),
        State::VerificationRequired => Some(
            "Google запросил верификацию аккаунта (ограничение на стороне аккаунта, не ошибка обхода). \
             Пройдите проверку в аккаунте Google или используйте другой аккаунт; Issue создавать не нужно.",
        ),
        State::AccountIneligible => Some(
            "Google отклонил сам аккаунт (not eligible for Gemini Code Assist). \
             Это ограничение на стороне аккаунта Google, а не патчера — попробуйте другой Google-аккаунт.",
        ),
        State::RateLimited => Some(
            "Достигнут лимит запросов (квота) аккаунта Google. Подождите сброса лимита или смените модель — это не ошибка обхода.",
        ),
        State::DeadLocalProxy => Some(
            "Клиент пытается подключиться через неработающий локальный прокси (127.0.0.1). \
             Проверьте системный прокси, переменные HTTP_PROXY/HTTPS_PROXY и jetski.cloudCodeUrl в settings.json.",
        ),
        State::RegionBlocked => Some(
            "Google API вернул региональный отказ (HTTP 400). Проверьте, что выше нет утечки на прямой IP Google, \
             отключите VPN или повторите пункт 1 для смены релея.",
        ),
        _ => None,
    }
}

fn report_stop_warning(state: crate::model_status::State) -> Option<&'static str> {
    use crate::model_status::State;
    if !state.is_account_restriction() {
        return None;
    }
    match state {
        State::LicenseRequired => Some(
            "В журнале обнаружена ошибка лицензии Google (#3501 / SUBSCRIPTION_REQUIRED). \
             Это ограничение аккаунта Google, а не ошибка обхода.",
        ),
        State::VerificationRequired => Some(
            "В журнале обнаружен запрос верификации аккаунта Google (Verification Required). \
             Это проверка безопасности аккаунта Google, а не ошибка обхода.",
        ),
        State::AccountIneligible => Some(
            "В журнале обнаружен отказ по аккаунту Google (AccountIneligible / not eligible). \
             Это ограничение самого аккаунта Google, а не ошибка патчера или обхода.",
        ),
        _ => None,
    }
}

fn diagnostics_overall_ok(
    agent_ok: bool,
    relay_failed: bool,
    dead_proxy_found: bool,
    observation_warning: bool,
) -> bool {
    agent_ok && !relay_failed && !dead_proxy_found && !observation_warning
}

fn merge_dead_proxy_descriptions(
    compat: &[crate::net::compatibility::DeadLocalProxy],
    platform_labels: &[String],
) -> Vec<String> {
    let mut lines: Vec<String> = compat
        .iter()
        .map(crate::net::compatibility::DeadLocalProxy::ui_description)
        .collect();
    for label in platform_labels {
        let already_covered = compat.iter().any(|item| {
            let port = item.target.port().to_string();
            label.contains(&port)
                && (label
                    .to_ascii_uppercase()
                    .contains(&item.key.to_ascii_uppercase())
                    || (item.source
                        == crate::net::compatibility::ProxySettingSource::WindowsWinInet
                        && label.contains("системный прокси")))
        });
        if !already_covered {
            lines.push(label.clone());
        }
    }
    lines
}

struct LocalDiagnosticsSnapshot {
    listen_ip: std::net::Ipv4Addr,
    relay_ok: bool,
    dns_health_ok: bool,
    matches_current: Option<bool>,
    registered: Result<bool, String>,
    running: Result<bool, String>,
    foreign_owners: Vec<crate::system::process::UdpPortOwner>,
    foreign_127_65_71_1: bool,
    rules: usize,
    hosts_count: usize,
    hosts_entries: Vec<(String, std::net::Ipv4Addr)>,
    egress: Option<crate::net::egress::Egress>,
    fake_ip_active: bool,
    dead_foreign_nrpt: Vec<crate::net::nrpt::ForeignRuleHealth>,
    dead_proxies: Vec<String>,
    dead_compat_safe: Vec<crate::net::compatibility::DeadLocalProxySummary>,
    zapret: crate::net::compatibility::ZapretDetection,
    dup_cli_warning: Option<String>,
    config_dir_perms: serde_json::Value,
    manual_paths: serde_json::Value,
    update_status: serde_json::Value,
    last_attempt: serde_json::Value,
}

fn conn_report_to_json(report: &crate::net::health::ConnReport) -> serde_json::Value {
    let error_stage = report.error.as_deref().map(|err| {
        if err.starts_with("DNS:") {
            "dns"
        } else if err.starts_with("TCP:") {
            "tcp"
        } else if err.starts_with("TLS") {
            "tls_or_certificate"
        } else if err.starts_with("HTTP") {
            "http"
        } else {
            "transport"
        }
    });
    serde_json::json!({
        "host": report.host,
        "resolved": report.resolved,
        "connected": report.connected,
        "latency_ms": report.latency_ms,
        "used_ipv6": report.used_ipv6,
        "looks_like_google": report.looks_like_google,
        "http_status": report.http_status,
        "status": if report.error.is_some() { "failed" } else { "transport_available" },
        "error_stage": error_stage
    })
}

fn build_live_doctor_snapshot(
    reports: &[crate::net::health::ConnReport],
    gemini: &crate::net::health::ConnReport,
    aistudio: &crate::net::health::ConnReport,
    local: &LocalDiagnosticsSnapshot,
    observation: &crate::model_status::Observation,
) -> serde_json::Value {
    let foreign_dns = !local.foreign_owners.is_empty() || local.foreign_127_65_71_1;
    let service_status = if foreign_dns {
        "port_53_conflict"
    } else if local.matches_current == Some(false) {
        "running_binary_mismatch"
    } else if local.relay_ok && local.dns_health_ok {
        "running"
    } else if local.relay_ok && !local.dns_health_ok {
        "degraded_ports"
    } else if matches!(local.running, Ok(true)) {
        "running_not_responding"
    } else if matches!(local.registered, Ok(true)) {
        "registered_not_running"
    } else {
        "not_installed"
    };
    let owner_labels: Vec<String> = local
        .foreign_owners
        .iter()
        .map(crate::system::process::UdpPortOwner::safe_label)
        .collect();
    let owned_hosts: Vec<serde_json::Value> = local
        .hosts_entries
        .iter()
        .map(|(h, ip)| serde_json::json!({"host": h, "ip": ip.to_string()}))
        .collect();
    let mut checks = serde_json::Map::new();
    checks.insert(
        "service".into(),
        serde_json::json!({
            "status": service_status,
            "registered": local.registered.as_ref().ok().copied(),
            "process_detected": local.running.as_ref().ok().copied(),
            "installed_matches_current": local.matches_current,
            "dns_port_responding": local.dns_health_ok,
            "health_port_responding": local.relay_ok,
            "foreign_dns_on_port_53": foreign_dns,
            "foreign_127_65_71_1_detected": local.foreign_127_65_71_1,
            "foreign_ag_dns_detected": local.foreign_owners.iter().any(|o| o.is_foreign_ag_dns),
            "port_53_owners": owner_labels,
            "relay_listen_ip": local.listen_ip.to_string(),
        }),
    );
    checks.insert(
        "model_observation".into(),
        serde_json::to_value(observation).unwrap_or(serde_json::Value::Null),
    );
    checks.insert(
        "proxy_environment".into(),
        serde_json::json!({
            "status": "ok",
            "dead_local_proxy_detected": !local.dead_proxies.is_empty(),
            "dead_local_proxies": local.dead_compat_safe,
            "cloud_code_url": if daily_mode_active() {
                serde_json::json!({"kind": "daily"})
            } else {
                serde_json::Value::Null
            },
        }),
    );
    checks.insert(
        "zapret".into(),
        serde_json::to_value(local.zapret).unwrap_or(serde_json::Value::Null),
    );
    checks.insert(
        "config_dir_permissions".into(),
        local.config_dir_perms.clone(),
    );
    checks.insert("manual_paths".into(), local.manual_paths.clone());
    checks.insert("update_status".into(), local.update_status.clone());
    checks.insert(
        "egress".into(),
        crate::diagnostics::egress_summary_from(local.egress.as_ref(), local.fake_ip_active),
    );
    checks.insert(
        "dead_foreign_nrpt".into(),
        crate::diagnostics::dead_foreign_nrpt_summary_from(
            &local.dead_foreign_nrpt,
            crate::net::nrpt::has_foreign_nrpt_backup(),
        ),
    );
    if local.dup_cli_warning.is_some() {
        checks.insert(
            "installations".into(),
            serde_json::json!({ "duplicate_cli_count": 2 }),
        );
    }
    for report in reports.iter().chain([gemini, aistudio]) {
        checks.insert(
            format!("connection:{}", report.host),
            conn_report_to_json(report),
        );
    }
    serde_json::json!({
        "schema_version": 1,
        "bypass_version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "architecture": std::env::consts::ARCH,
        "hosts": {"status": "ok", "owned_entries": owned_hosts},
        "last_attempt": local.last_attempt.clone(),
        "checks": serde_json::Value::Object(checks),
    })
}

fn prompt_doctor_repairs(diagnosis: &crate::doctor::DoctorReport) {
    let guided = diagnosis.guided_fixes();
    for action in &guided {
        if let Ok(outcome) = crate::doctor::apply_fix(action) {
            println!(
                "\n  {} {}",
                mark(Tone::Warn),
                style::bold(&outcome.summary_ru)
            );
            for detail in &outcome.details {
                println!("    {} {detail}", style::BULLET);
            }
        }
    }
    let mutating = diagnosis.mutating_fixes();
    if mutating.is_empty() {
        return;
    }
    println!(
        "\n  {}",
        style::bold(&paint(
            Tone::Accent,
            "Доступны безопасные автоисправления (с резервной копией):"
        ))
    );
    for (idx, action) in mutating.iter().enumerate() {
        println!("    {}. {}", idx + 1, action.preview_ru());
    }
    println!();
    style::menu_item("1", "Применить указанные исправления", Tone::Ok);
    style::menu_item("0", "Пропустить — ничего не менять", Tone::Plain);
    println!();
    if choose(&["1", "0"]) == "1" {
        for action in &mutating {
            match crate::doctor::apply_fix(action) {
                Ok(outcome) => {
                    let tone = if outcome.applied { Tone::Ok } else { Tone::Warn };
                    println!("  {} {}", mark(tone), outcome.summary_ru);
                    for detail in &outcome.details {
                        println!("    {} {detail}", style::BULLET);
                    }
                    if let Some(backup) = &outcome.backup_path {
                        println!(
                            "    {} Резервная копия: {}",
                            paint(Tone::Muted, "Бэкап:"),
                            display_path(backup)
                        );
                    }
                }
                Err(error) => {
                    operation_error("Не удалось выполнить автоисправление", &error);
                }
            }
        }
    }
}

pub fn handle_doctor(json_output: bool, apply_fixes: bool) -> bool {
    if json_output {
        let (_, report) = crate::doctor::collect_and_analyze();
        match serde_json::to_string_pretty(&report) {
            Ok(text) => {
                println!("{text}");
                return true;
            }
            Err(error) => {
                eprintln!("Не удалось сформировать JSON-отчёт Auto-Doctor: {error}");
                return false;
            }
        }
    }
    banner();
    style::screen_title("AUTO-DOCTOR — ДИАГНОСТИКА И РЕМОНТ");
    let (_, report) = {
        let progress = Progress::new();
        progress.working("Собираем и анализируем диагностику системы");
        crate::doctor::collect_and_analyze()
    };
    crate::doctor::render_report(&report);
    crate::doctor::print_issue_summary_header(&report);
    if apply_fixes {
        println!(
            "\n  {}",
            style::bold(&paint(
                Tone::Accent,
                "Применение безопасных автоисправлений (--fix):"
            ))
        );
        return crate::doctor::run_explicit_fixes(&report);
    }
    for guided in report.guided_fixes() {
        if let Ok(outcome) = crate::doctor::apply_fix(&guided) {
            println!(
                "\n  {} {}",
                mark(Tone::Warn),
                style::bold(&outcome.summary_ru)
            );
            for detail in &outcome.details {
                println!("    {} {detail}", style::BULLET);
            }
        }
    }
    if report.has_mutating_fixes() {
        println!(
            "\n  {} Для применения безопасных автоисправлений (с бэкапом) запустите: antigravity-bypass-russia doctor --fix",
            paint(Tone::Accent, "Подсказка:")
        );
    }
    report.healthy
}

fn format_transport_error(raw: &str) -> String {
    let cleaned = readable_cause(raw);
    if cleaned.is_empty() {
        return "неизвестная ошибка".to_owned();
    }
    let lower = cleaned.to_lowercase();
    if lower.contains("http header exceeds") {
        return "сервер прислал слишком большой заголовок ответа".to_owned();
    }
    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("общий срок проверки истёк")
    {
        return "превышено время ожидания ответа".to_owned();
    }
    if lower.contains("connection refused")
        || lower.contains("активно отверг")
        || lower.contains("подключение не установлено")
    {
        return "соединение отклонено".to_owned();
    }
    if lower.contains("unexpected eof")
        || lower.contains("http write: eof")
        || lower.contains("http header: eof")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("forcibly closed")
        || lower.contains("принудительно разорвал")
    {
        return "соединение оборвалось (возможно, вмешательство сети, VPN или zapret)".to_owned();
    }
    if lower.contains("tls/certificate")
        || lower.contains("certificate")
        || lower.contains("handshake")
        || lower.starts_with("tls:")
        || lower.contains("ssl")
    {
        return "ошибка защищённого соединения (TLS/сертификат)".to_owned();
    }
    if lower.starts_with("dns:")
        || lower.contains("no such host")
        || lower.contains("failed to lookup")
        || lower.contains("name or service not known")
        || lower.contains("temporary failure in name resolution")
        || lower.contains("такой хост неизвестен")
    {
        return "не удалось определить адрес сервера (ошибка DNS)".to_owned();
    }
    if lower.contains("network is unreachable")
        || lower.contains("host is unreachable")
        || lower.contains("no route to host")
    {
        return "сеть недоступна".to_owned();
    }
    if lower.contains("invalid status line") || lower.contains("invalid final status") {
        return "некорректный ответ сервера".to_owned();
    }
    if let Some(code) = cleaned
        .strip_prefix("HTTP ")
        .filter(|rest| rest.len() == 3 && rest.chars().all(|c| c.is_ascii_digit()))
    {
        return format!("ошибка на стороне сервера (HTTP {code})");
    }
    cleaned
}

fn format_agent_status_lines(
    reports: &[crate::net::health::ConnReport],
    daily_active_and_healthy: bool,
) -> (Vec<(bool, String)>, bool) {
    let classified: Vec<_> = reports
        .iter()
        .map(|report| (report, classify_conn_report(report, daily_active_and_healthy)))
        .collect();
    if !classified.is_empty()
        && classified
            .iter()
            .all(|(_, verdict)| *verdict == ConnVerdict::Ok)
    {
        let total = classified.len();
        return (
            vec![(
                false,
                format!(
                    "  {} Серверы Antigravity ({total} из {total}): связь есть",
                    mark(Tone::Ok)
                ),
            )],
            true,
        );
    }

    let mut lines = Vec::new();
    let mut agent_ok = true;
    for (report, verdict) in classified {
        let label = capitalized(crate::net::server_label(&report.host));
        match verdict {
            ConnVerdict::Ok => {
                lines.push((false, format!("  {} {label}: связь есть", mark(Tone::Ok))));
            }
            ConnVerdict::PrimarySkippedMuted => {
                lines.push((
                    false,
                    format!(
                        "  {} {label}: недоступен, используется резервный daily — это штатно",
                        mark(Tone::Muted)
                    ),
                ));
            }
            ConnVerdict::DirectGoogleLeak { ip } => {
                let suffix = ip
                    .as_deref()
                    .map(|ip| format!(" ({ip})"))
                    .unwrap_or_default();
                lines.push((
                    true,
                    format!(
                        "  {} {label}: трафик идёт напрямую на Google{suffix} в обход прокси",
                        mark(Tone::Error)
                    ),
                ));
                agent_ok = false;
            }
            ConnVerdict::FakeIpWarn { ip } => {
                let suffix = ip
                    .as_deref()
                    .map(|ip| format!(" ({ip})"))
                    .unwrap_or_default();
                lines.push((
                    false,
                    format!(
                        "  {} {label}: перехвачено VPN в режиме TUN{suffix}",
                        mark(Tone::Warn)
                    ),
                ));
            }
            ConnVerdict::Ipv6Warn { ip } => {
                let suffix = ip
                    .as_deref()
                    .map(|ip| format!(" ({ip})"))
                    .unwrap_or_default();
                lines.push((
                    false,
                    format!(
                        "  {} {label}: используется IPv6{suffix} — возможна утечка региона",
                        mark(Tone::Warn)
                    ),
                ));
            }
            ConnVerdict::Error => {
                let detail = format_transport_error(report.error.as_deref().unwrap_or(""));
                lines.push((
                    true,
                    format!("  {} {label}: нет связи ({detail})", mark(Tone::Error)),
                ));
                agent_ok = false;
            }
        }
    }
    (lines, agent_ok)
}

fn format_web_status_lines(
    gemini: &crate::net::health::ConnReport,
    aistudio: &crate::net::health::ConnReport,
) -> Vec<String> {
    let gemini_verdict = classify_conn_report(gemini, false);
    let aistudio_verdict = classify_conn_report(aistudio, false);
    if gemini_verdict == ConnVerdict::Ok && aistudio_verdict == ConnVerdict::Ok {
        return vec![format!(
            "  {} Веб-сервисы (Gemini, AI Studio): связь есть",
            mark(Tone::Ok)
        )];
    }

    let mut lines = vec!["  Веб-сервисы (Gemini / AI Studio):".to_owned()];
    for (report, verdict, label) in [
        (gemini, gemini_verdict, "Gemini (gemini.google.com)"),
        (aistudio, aistudio_verdict, "AI Studio (aistudio.google.com)"),
    ] {
        match verdict {
            ConnVerdict::Ok => {
                lines.push(format!("    {} {label}: связь есть", mark(Tone::Ok)));
            }
            ConnVerdict::DirectGoogleLeak { ip } => {
                let suffix = ip
                    .as_deref()
                    .map(|ip| format!(" ({ip})"))
                    .unwrap_or_default();
                lines.push(format!(
                    "    {} {label}: трафик идёт напрямую на Google{suffix}",
                    mark(Tone::Error)
                ));
            }
            ConnVerdict::FakeIpWarn { ip } => {
                let suffix = ip
                    .as_deref()
                    .map(|ip| format!(" ({ip})"))
                    .unwrap_or_default();
                lines.push(format!(
                    "    {} {label}: перехвачено VPN в режиме TUN{suffix}",
                    mark(Tone::Warn)
                ));
            }
            ConnVerdict::Ipv6Warn { ip } => {
                let suffix = ip
                    .as_deref()
                    .map(|ip| format!(" ({ip})"))
                    .unwrap_or_default();
                lines.push(format!(
                    "    {} {label}: используется IPv6{suffix} — возможна утечка региона",
                    mark(Tone::Warn)
                ));
            }
            ConnVerdict::Error => {
                let detail = format_transport_error(report.error.as_deref().unwrap_or(""));
                lines.push(format!(
                    "    {} {label}: нет связи ({detail})",
                    mark(Tone::Warn)
                ));
            }
            ConnVerdict::PrimarySkippedMuted => {}
        }
    }
    lines
}

fn format_network_status(
    vpn_active: bool,
    fake_ip_active: bool,
    dead_proxy_found: bool,
    zapret_detected: bool,
) -> Option<(Tone, String)> {
    let mut parts = Vec::new();
    if fake_ip_active {
        parts.push("обнаружен VPN (режим TUN)");
    } else if vpn_active {
        parts.push("активен VPN");
    }
    if dead_proxy_found {
        parts.push("неработающий локальный прокси");
    }
    if zapret_detected {
        parts.push("обнаружен zapret");
    }
    if parts.is_empty() {
        return None;
    }
    let tone = if dead_proxy_found {
        Tone::Error
    } else {
        Tone::Warn
    };
    Some((tone, format!("  {} Сеть: {}", mark(tone), parts.join("; "))))
}

fn diagnostics_model_label(observation: &crate::model_status::Observation) -> &'static str {
    use crate::model_status::State;
    match observation.state {
        State::StreamStarted => "есть ответы за последние 15 мин",
        State::NoRecentEvents => "нет запросов за последние 15 мин",
        State::NoLogs => "журналы пока не найдены",
        _ => observation.label(),
    }
}

fn model_context_notes(observation: &crate::model_status::Observation) -> Vec<&'static str> {
    use crate::model_status::State;
    let mut notes = Vec::new();
    match observation.state {
        State::NoRecentEvents | State::NoLogs => {
            notes.push("Откройте Antigravity и отправьте короткий запрос.");
        }
        State::StreamStarted => {
            notes.push("Начало ответа не подтверждает его завершение.");
            if observation.last_failure.is_some() {
                notes.push(
                    "Ранее за последние 15 минут была ошибка; начало нового ответа её не опровергает.",
                );
            }
        }
        _ => {}
    }
    if observation.partial {
        notes.push("Прочитана только часть журналов; сведения могут быть неполными.");
    }
    notes
}

fn diagnosis_covers_model_state(
    diagnosis: &crate::doctor::DoctorReport,
    state: crate::model_status::State,
) -> bool {
    use crate::model_status::State;
    let expected_id = match state {
        State::LicenseRequired => "account_license_3501",
        State::VerificationRequired => "account_verification_required",
        State::AccountIneligible => "account_ineligible",
        State::RateLimited => "account_rate_limited",
        State::DeadLocalProxy => "dead_local_proxy",
        State::RegionBlocked => "geo_blocked_relay_or_region_refusal",
        _ => return false,
    };
    diagnosis.findings.iter().any(|f| f.id == expected_id)
}

pub fn handle_diagnostics() -> bool {
    clear_screen();
    banner();
    style::screen_title("ПРОВЕРКА ПОДКЛЮЧЕНИЯ");
    // Run log inspection, web probes and local service/network checks alongside
    // the Agent probes so diagnostics stays within one short wait.
    let observation_job = std::thread::spawn(crate::model_status::snapshot);
    let gemini_job = std::thread::spawn(|| crate::net::health::probe_host("gemini.google.com"));
    let aistudio_job = std::thread::spawn(|| crate::net::health::probe_host("aistudio.google.com"));
    let local_job = std::thread::spawn(|| {
        let listen_ip = crate::net::relay::listen_ipv4();
        let relay_ok = crate::net::relay_ready_on(listen_ip, std::time::Duration::from_millis(250));
        let registered = crate::system::service::registered_state();
        let running = crate::system::service::running_state();
        let matches_current = if matches!(running, Ok(true)) || relay_ok {
            crate::system::service::installed_matches_current()
        } else {
            None
        };
        let dns_health_ok = if relay_ok {
            crate::net::relay_dns_health_on(listen_ip, std::time::Duration::from_millis(500))
        } else {
            false
        };
        let need_port_53_inspection =
            !relay_ok || (!dns_health_ok && matches_current != Some(false));
        let mut foreign_owners = if need_port_53_inspection {
            crate::system::process::udp_port_owners_detailed(
                listen_ip,
                crate::net::relay::LISTEN_PORT,
            )
            .into_iter()
            .filter(|owner| !owner.is_our_service)
            .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        if need_port_53_inspection {
            for extra in crate::system::process::foreign_ag_dns_processes() {
                if !foreign_owners.iter().any(|owner| owner.pid == extra.pid) {
                    foreign_owners.push(extra);
                }
            }
        }
        let foreign_127_65_71_1 = if need_port_53_inspection {
            crate::net::probe_foreign_dns_answers(listen_ip, std::time::Duration::from_millis(250))
                .is_some_and(|addrs| {
                    addrs.contains(&std::net::IpAddr::V4(crate::net::FOREIGN_AG_DNS_ANSWER))
                })
        } else {
            false
        };
        let (rules, _, _) = crate::net::nrpt::get_nrpt_status_info();
        let hosts_entries = crate::net::hosts::owned_entries().unwrap_or_default();
        let hosts_count = hosts_entries.len();
        let egress = crate::net::egress::detect();
        let fake_ip_active = egress.as_ref().is_some_and(|e| e.fake_ip_active);
        let dead_foreign_nrpt = crate::net::nrpt::detect_dead_foreign_nrpt().unwrap_or_default();
        let dead_compat = crate::net::compatibility::detect_dead_local_proxies();
        let dead_compat_safe: Vec<_> = dead_compat
            .iter()
            .map(crate::net::compatibility::DeadLocalProxy::safe_summary)
            .collect();
        let dead_platform = crate::diagnostics::dead_local_proxies();
        let dead_proxies = merge_dead_proxy_descriptions(&dead_compat, &dead_platform);
        let zapret = crate::net::compatibility::detect_zapret();
        let dup_cli_warning = crate::core::patcher::duplicate_cli_warning(
            &find_installation_targets(&find_installations()),
        );
        let config_dir_perms = crate::diagnostics::config_dir_permissions_summary();
        let manual_paths = crate::diagnostics::manual_paths_summary();
        let update_status = crate::diagnostics::update_status_summary();
        let last_attempt = crate::diagnostics::last_attempt_summary();
        LocalDiagnosticsSnapshot {
            listen_ip,
            relay_ok,
            dns_health_ok,
            matches_current,
            registered,
            running,
            foreign_owners,
            foreign_127_65_71_1,
            rules,
            hosts_count,
            hosts_entries,
            egress,
            fake_ip_active,
            dead_foreign_nrpt,
            dead_proxies,
            dead_compat_safe,
            zapret,
            dup_cli_warning,
            config_dir_perms,
            manual_paths,
            update_status,
            last_attempt,
        }
    });
    let reports = {
        let progress = Progress::new();
        progress.working("Проверяем связь с серверами Google");
        crate::net::health::probe_all()
    };
    let daily_active_and_healthy = daily_mode_active() && daily_is_healthy(&reports);
    let gemini_report = gemini_job
        .join()
        .unwrap_or_else(|_| crate::net::health::probe_host("gemini.google.com"));
    let aistudio_report = aistudio_job
        .join()
        .unwrap_or_else(|_| crate::net::health::probe_host("aistudio.google.com"));
    let local = local_job
        .join()
        .unwrap_or_else(|_| LocalDiagnosticsSnapshot {
            listen_ip: crate::net::relay::listen_ipv4(),
            relay_ok: false,
            dns_health_ok: false,
            matches_current: None,
            registered: Err("ошибка проверки".into()),
            running: Err("ошибка проверки".into()),
            foreign_owners: Vec::new(),
            foreign_127_65_71_1: false,
            rules: 0,
            hosts_count: 0,
            hosts_entries: Vec::new(),
            egress: None,
            fake_ip_active: false,
            dead_foreign_nrpt: Vec::new(),
            dead_proxies: Vec::new(),
            dead_compat_safe: Vec::new(),
            zapret: crate::net::compatibility::ZapretDetection::default(),
            dup_cli_warning: None,
            config_dir_perms: serde_json::json!({"status": "ok"}),
            manual_paths: serde_json::json!({"status": "ok", "count": 0, "self_binary_saved": false}),
            update_status: serde_json::json!({"status": "not_checked"}),
            last_attempt: serde_json::json!({"status": "not_found"}),
        });
    let observation = observation_job
        .join()
        .unwrap_or_else(|_| crate::model_status::snapshot());
    let doctor_snapshot = build_live_doctor_snapshot(
        &reports,
        &gemini_report,
        &aistudio_report,
        &local,
        &observation,
    );
    let diagnosis = crate::doctor::analyze(&doctor_snapshot);

    let (agent_lines, agent_ok) = format_agent_status_lines(&reports, daily_active_and_healthy);
    for (is_err, line) in agent_lines {
        if is_err {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }

    for line in format_web_status_lines(&gemini_report, &aistudio_report) {
        println!("{line}");
    }

    let bypass_configured = local.rules > 0 || local.hosts_count > 0;
    let has_foreign_port53 = !local.foreign_owners.is_empty() || local.foreign_127_65_71_1;
    let mut relay_failed = false;
    if local.relay_ok && (local.dns_health_ok || local.matches_current == Some(false)) {
        if local.matches_current == Some(false) {
            println!(
                "  {} Служба обхода: работает устаревшая версия (выполните пункт 1)",
                mark(Tone::Warn)
            );
        } else if local.listen_ip.to_string() != crate::net::relay::LISTEN_IP {
            println!(
                "  {} Служба обхода: работает ({}:{})",
                mark(Tone::Ok),
                local.listen_ip,
                crate::net::relay::LISTEN_PORT
            );
        } else {
            println!("  {} Служба обхода: работает", mark(Tone::Ok));
        }
    } else if local.relay_ok && !local.dns_health_ok {
        if has_foreign_port53 {
            eprintln!(
                "  {} Служба обхода: конфликт на порту 53",
                mark(Tone::Error)
            );
        } else {
            eprintln!(
                "  {} Служба обхода: локальный DNS заблокирован фаерволом, антивирусом или VPN",
                mark(Tone::Error)
            );
        }
        relay_failed = true;
    } else if matches!(local.running, Ok(true)) {
        if has_foreign_port53 {
            eprintln!(
                "  {} Служба обхода: запущена, но порт 53 занят другой программой",
                mark(Tone::Error)
            );
        } else {
            eprintln!(
                "  {} Служба обхода: запущена, но не отвечает",
                mark(Tone::Error)
            );
        }
        relay_failed = true;
    } else if has_foreign_port53 {
        eprintln!(
            "  {} Служба обхода: не отвечает (порт 53 занят другой программой)",
            mark(Tone::Error)
        );
        relay_failed = true;
    } else if bypass_configured {
        eprintln!(
            "  {} Служба обхода: не запущена при включённом обходе",
            mark(Tone::Error)
        );
        relay_failed = true;
    } else {
        println!(
            "  {} Служба обхода: выключена (для включения выберите пункт 1)",
            mark(Tone::Muted)
        );
    }

    let obs_tone = match observation.state {
        crate::model_status::State::StreamStarted => Tone::Ok,
        crate::model_status::State::RegionBlocked | crate::model_status::State::DeadLocalProxy => {
            Tone::Error
        }
        _ if observation.warning() => Tone::Warn,
        _ => Tone::Muted,
    };
    println!(
        "  {} Модель: {}",
        mark(obs_tone),
        diagnostics_model_label(&observation)
    );
    if !diagnosis_covers_model_state(&diagnosis, observation.state) {
        if let Some(explanation) = model_explanation(observation.state) {
            println!("    {}", paint(obs_tone, explanation));
        }
    }
    for note in model_context_notes(&observation) {
        println!("    {}", paint(Tone::Muted, note));
    }

    #[cfg(windows)]
    let vpn_active = crate::net::windows_connect::vpn_present()
        || local.egress.as_ref().is_some_and(|e| e.vpn_active);
    #[cfg(not(windows))]
    let vpn_active = local.egress.as_ref().is_some_and(|e| e.vpn_active);
    let dead_proxy_found = !local.dead_proxies.is_empty();
    if let Some((tone, line)) = format_network_status(
        vpn_active,
        local.fake_ip_active,
        dead_proxy_found,
        local.zapret.detected(),
    ) {
        if tone == Tone::Error {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }

    for report in reports.iter().chain([&gemini_report, &aistudio_report]) {
        crate::net::relay::log_event(&format!("Диагностика: {report:?}"));
    }
    #[cfg(windows)]
    crate::net::relay::log_event(&format!(
        "System DoH disabled: {}",
        crate::net::doh::is_doh_disabled()
    ));
    crate::net::relay::log_event(&format!(
        "VPN active: {vpn_active}; relay listen_ip: {}; dns_health_ok: {}; zapret: {}",
        local.listen_ip,
        local.dns_health_ok,
        local.zapret.detected()
    ));
    crate::doctor::render_compact_user(&diagnosis);
    if crate::system::env::args().len() <= 1
        && (diagnosis.has_mutating_fixes() || !diagnosis.guided_fixes().is_empty())
    {
        prompt_doctor_repairs(&diagnosis);
    }

    let ok = diagnostics_overall_ok(
        agent_ok,
        relay_failed,
        dead_proxy_found,
        observation.warning(),
    );
    if !ok {
        print_error_details();
    }
    pause();
    ok
}

pub fn handle_save_diagnostics(directory: Option<&std::path::Path>) -> bool {
    if let Some(path) = directory {
        if !path.is_dir() {
            eprintln!("  Не удалось сохранить диагностику: Каталог для отчёта не существует");
            return false;
        }
    }
    let interactive = directory.is_none() && crate::system::env::args().len() <= 1;
    if interactive {
        if let Some(update) = crate::update_check::available_update() {
            println!(
                "\n  {} {}",
                mark(Tone::Warn),
                paint(Tone::Warn, &crate::update_check::format_notice(&update))
            );
            println!(
                "    Обновите утилиту до v{} перед отправкой нового Issue — возможно, проблема уже исправлена.",
                update.latest_version
            );
        }
    }
    let obs = crate::model_status::snapshot_for_diagnostics();
    if let Some(warning) = report_stop_warning(obs.state) {
        println!();
        println!(
            "  {} {}",
            mark(Tone::Warn),
            style::bold(&paint(Tone::Warn, "Внимание перед созданием Issue:"))
        );
        println!("    {warning}");
        println!(
            "    Если проблема связана только с этим сообщением, создавать Issue не требуется."
        );
        if interactive {
            println!();
            style::menu_item("1", "Всё равно сохранить отчёт диагностики", Tone::Plain);
            style::menu_item("0", "Отмена — вернуться в меню", Tone::Ok);
            println!();
            if choose(&["1", "0"]) == "0" {
                return false;
            }
        }
    }
    println!("\n  Собираем диагностику подключения и приложения…");
    println!("  Отчёт сохраняется локально; тексты переписок и токены не включаются.");
    let (raw, diagnosis) = crate::doctor::collect_and_analyze();
    let ok = match crate::doctor::save_report(directory, &raw) {
        Ok(path) => {
            println!("\n  Диагностика сохранена:\n  {}", display_path(&path));
            crate::doctor::print_issue_summary_header(&diagnosis);
            crate::doctor::render_compact(&diagnosis);
            println!("\n  Файл можно приложить к Issue.");
            if interactive
                && (diagnosis.has_mutating_fixes() || !diagnosis.guided_fixes().is_empty())
            {
                prompt_doctor_repairs(&diagnosis);
            }
            true
        }
        Err(error) => {
            eprintln!("  Не удалось сохранить диагностику: {error}");
            false
        }
    };
    pause();
    ok
}

#[cfg(test)]
mod diagnostics_ui_tests {
    use super::*;
    use crate::model_status::State;
    use crate::net::health::ConnReport;

    #[test]
    fn conn_report_classification_catches_google_leak_fake_ip_ipv6_and_daily_skip() {
        let proxy_ok = ConnReport {
            host: crate::net::provider::DAILY_CLOUD_CODE.into(),
            resolved: vec!["45.131.64.204".into()],
            connected: Some("45.131.64.204:443".into()),
            http_status: Some(404),
            ..Default::default()
        };
        assert_eq!(classify_conn_report(&proxy_ok, false), ConnVerdict::Ok);

        // Direct Google IP must be an error even when HTTP status < 500 (error == None).
        let direct_google = ConnReport {
            host: crate::net::provider::PRIMARY_CLOUD_CODE.into(),
            resolved: vec!["172.217.116.4".into()],
            connected: Some("172.217.116.4:443".into()),
            looks_like_google: true,
            http_status: Some(404),
            ..Default::default()
        };
        assert_eq!(
            classify_conn_report(&direct_google, true),
            ConnVerdict::DirectGoogleLeak {
                ip: Some("172.217.116.4".into())
            }
        );

        // Fake-IP (198.18.0.0/15 and 240.0.0.0/4) must warn.
        let fake_ip = ConnReport {
            host: crate::net::provider::DAILY_CLOUD_CODE.into(),
            resolved: vec!["198.18.0.42".into()],
            connected: Some("198.18.0.42:443".into()),
            http_status: Some(200),
            ..Default::default()
        };
        assert_eq!(
            classify_conn_report(&fake_ip, false),
            ConnVerdict::FakeIpWarn {
                ip: Some("198.18.0.42".into())
            }
        );
        let fake_ip_240 = ConnReport {
            host: crate::net::provider::DAILY_CLOUD_CODE.into(),
            resolved: vec!["240.1.1.1".into()],
            connected: Some("240.1.1.1:443".into()),
            http_status: Some(200),
            ..Default::default()
        };
        assert_eq!(
            classify_conn_report(&fake_ip_240, false),
            ConnVerdict::FakeIpWarn {
                ip: Some("240.1.1.1".into())
            }
        );
        assert!(crate::net::egress::is_fake_ip("198.18.0.1".parse().unwrap()));
        assert!(crate::net::egress::is_fake_ip(
            "198.19.255.254".parse().unwrap()
        ));
        assert!(crate::net::egress::is_fake_ip("240.0.0.1".parse().unwrap()));
        assert!(crate::net::egress::is_fake_ip("240.1.1.1".parse().unwrap()));
        assert!(!crate::net::egress::is_fake_ip(
            "255.255.255.255".parse().unwrap()
        ));
        assert!(!crate::net::egress::is_fake_ip(
            "198.17.0.1".parse().unwrap()
        ));
        assert!(!crate::net::egress::is_fake_ip(
            "198.20.0.1".parse().unwrap()
        ));

        // IPv6 must warn.
        let ipv6 = ConnReport {
            host: "gemini.google.com".into(),
            resolved: vec!["2001:db8::1".into()],
            connected: Some("[2001:db8::1]:443".into()),
            used_ipv6: true,
            http_status: Some(200),
            ..Default::default()
        };
        assert_eq!(
            classify_conn_report(&ipv6, false),
            ConnVerdict::Ipv6Warn {
                ip: Some("2001:db8::1".into())
            }
        );

        // #105: unreachable primary cloudcode-pa is Muted (not error) when daily is active & healthy.
        let primary_down = ConnReport {
            host: crate::net::provider::PRIMARY_CLOUD_CODE.into(),
            error: Some("TLS: общий срок проверки истёк".into()),
            ..Default::default()
        };
        assert_eq!(
            classify_conn_report(&primary_down, true),
            ConnVerdict::PrimarySkippedMuted
        );
        assert_eq!(
            classify_conn_report(&primary_down, false),
            ConnVerdict::Error
        );
    }

    #[test]
    fn diagnostics_return_code_and_report_stop_warnings_reflect_model_state() {
        assert!(diagnostics_overall_ok(true, false, false, false));
        assert!(!diagnostics_overall_ok(true, false, false, true));
        assert!(!diagnostics_overall_ok(true, true, false, false));
        assert!(!diagnostics_overall_ok(true, false, true, false));
        assert!(!diagnostics_overall_ok(false, false, false, false));

        for state in [
            State::LicenseRequired,
            State::VerificationRequired,
            State::AccountIneligible,
        ] {
            assert!(report_stop_warning(state).is_some(), "{state:?}");
            assert!(model_explanation(state).is_some(), "{state:?}");
        }
        for state in [
            State::RegionBlocked,
            State::DeadLocalProxy,
            State::RateLimited,
        ] {
            assert!(report_stop_warning(state).is_none(), "{state:?}");
            assert!(model_explanation(state).is_some(), "{state:?}");
        }
        assert!(report_stop_warning(State::NoRecentEvents).is_none());
        assert!(model_explanation(State::NoRecentEvents).is_none());
    }

    #[test]
    fn merge_dead_proxy_descriptions_deduplicates_overlapping_sources() {
        use crate::net::compatibility::{DeadLocalProxy, ProxySettingSource};
        use std::net::{Ipv4Addr, SocketAddr};

        let compat = vec![
            DeadLocalProxy {
                source: ProxySettingSource::ProcessEnv,
                key: "HTTPS_PROXY".into(),
                target: SocketAddr::from((Ipv4Addr::LOCALHOST, 53129)),
                raw_value: "http://127.0.0.1:53129".into(),
                file_path: None,
                product: None,
            },
            DeadLocalProxy {
                source: ProxySettingSource::WindowsWinInet,
                key: "ProxyServer".into(),
                target: SocketAddr::from((Ipv4Addr::LOCALHOST, 7890)),
                raw_value: "127.0.0.1:7890".into(),
                file_path: None,
                product: None,
            },
        ];
        let platform = vec![
            "HTTPS_PROXY=127.0.0.1:53129".to_owned(),
            "системный прокси 127.0.0.1:7890".to_owned(),
            "системный прокси 127.0.0.1:9999".to_owned(),
        ];
        let merged = merge_dead_proxy_descriptions(&compat, &platform);
        assert_eq!(merged.len(), 3);
        assert!(merged[0].contains("HTTPS_PROXY") && merged[0].contains("53129"));
        assert!(merged[1].contains("WinINET") && merged[1].contains("7890"));
        assert_eq!(merged[2], "системный прокси 127.0.0.1:9999");
    }

    #[test]
    fn advice_for_distinguishes_wfp_block_and_self_explanatory_conflicts() {
        let wfp = advice_for(
            "Локальный UDP-порт 53 службы (127.0.0.53:53) заблокирован фаерволом, антивирусом или VPN (WFP)",
        );
        assert!(wfp.unwrap().contains("фаервола"));
        assert_eq!(
            advice_for("Обрыв TLS. Добавьте домены Google AI / IP релеев в исключения zapret"),
            None
        );
        assert_eq!(
            advice_for("Запущен чужой ag_dns.exe — остановите его вручную"),
            None
        );
    }

    #[test]
    fn healthy_servers_and_web_services_collapse_and_expand_on_failure() {
        let ok_report = |host: &str| ConnReport {
            host: host.into(),
            resolved: vec!["45.131.64.204".into()],
            connected: Some("45.131.64.204:443".into()),
            http_status: Some(404),
            ..Default::default()
        };
        let all_ok: Vec<ConnReport> = crate::net::provider::NRPT_AGENT
            .iter()
            .map(|h| ok_report(h))
            .collect();
        let (lines, ok) = format_agent_status_lines(&all_ok, false);
        assert!(ok);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].1.contains("Серверы Antigravity (4 из 4): связь есть"),
            "{}",
            lines[0].1
        );

        let mut with_error: Vec<ConnReport> = crate::net::provider::NRPT_AGENT
            .iter()
            .map(|h| ok_report(h))
            .collect();
        with_error[0].error = Some("HTTP header exceeds 16 KiB".into());
        let (expanded, ok) = format_agent_status_lines(&with_error, false);
        assert!(!ok);
        assert_eq!(expanded.len(), 4);
        assert!(
            expanded[0].1.contains("слишком большой заголовок ответа"),
            "{}",
            expanded[0].1
        );
        assert!(!expanded[0].1.contains("HTTP header exceeds"), "{}", expanded[0].1);

        let gemini_ok = ok_report("gemini.google.com");
        let aistudio_ok = ok_report("aistudio.google.com");
        let web_ok = format_web_status_lines(&gemini_ok, &aistudio_ok);
        assert_eq!(web_ok.len(), 1);
        assert!(
            web_ok[0].contains("Веб-сервисы (Gemini, AI Studio): связь есть"),
            "{}",
            web_ok[0]
        );

        let mut gemini_fail = gemini_ok;
        gemini_fail.error = Some("TLS/certificate: unexpected eof".into());
        let web_expanded = format_web_status_lines(&gemini_fail, &aistudio_ok);
        assert_eq!(web_expanded.len(), 3);
        assert!(
            web_expanded[1].contains("соединение оборвалось"),
            "{}",
            web_expanded[1]
        );
    }

    #[test]
    fn transport_errors_network_line_and_model_notes_are_plain_russian() {
        assert!(format_transport_error("HTTP header exceeds 16 KiB")
            .contains("слишком большой заголовок"));
        assert!(format_transport_error("TCP: connection timed out (os error 10060)")
            .contains("превышено время ожидания"));
        assert!(format_transport_error("TCP: Connection refused (os error 10061)")
            .contains("соединение отклонено"));
        assert!(format_transport_error("TLS/certificate: unexpected eof")
            .contains("соединение оборвалось"));
        assert!(format_transport_error("TLS/certificate: unknown issuer")
            .contains("защищённого соединения"));
        assert_eq!(
            format_transport_error("HTTP 502"),
            "ошибка на стороне сервера (HTTP 502)"
        );

        assert_eq!(format_network_status(false, false, false, false), None);
        let (tone, line) = format_network_status(true, true, false, false).unwrap();
        assert_eq!(tone, Tone::Warn);
        assert!(line.contains("Сеть: обнаружен VPN (режим TUN)"), "{line}");

        let make_obs = |state: State| crate::model_status::Observation {
            state,
            observed_at: None,
            last_failure: None,
            files_checked: 1,
            partial: false,
            completion_confirmed: false,
        };
        let idle_notes = model_context_notes(&make_obs(State::NoRecentEvents));
        assert_eq!(idle_notes.len(), 1);
        assert!(idle_notes[0].contains("Откройте Antigravity"));

        let stream_notes = model_context_notes(&make_obs(State::StreamStarted));
        assert_eq!(stream_notes.len(), 1);
        assert!(stream_notes[0].contains("Начало ответа не подтверждает"));

        assert!(model_context_notes(&make_obs(State::RegionBlocked)).is_empty());
    }
}

pub fn run_app() {
    crate::update_check::start_background_check();
    loop {
        clear_screen();
        banner();
        print_dashboard();
        if let Some(update) = crate::update_check::available_update() {
            println!(
                "  {} {}\n",
                mark(Tone::Warn),
                paint(Tone::Warn, &crate::update_check::format_notice(&update))
            );
        }

        style::menu_item("1", "Включить обход", Tone::Ok);
        style::menu_item("2", "Настроить только файлы приложения", Tone::Plain);
        style::menu_item("3", "Настроить только подключение", Tone::Plain);
        style::menu_item("4", "Пути к Antigravity", Tone::Plain);
        style::menu_item("5", "Проверить подключение (Auto-Doctor)", Tone::Accent);
        style::menu_item("6", "Отключить обход", Tone::Error);
        style::menu_item("7", "Сохранить диагностику", Tone::Plain);
        style::menu_item("8", "Установить/удалить веб-обход в браузере (Gemini, AI Studio)", Tone::Accent);
        println!();
        style::menu_item("0", "Выход", Tone::Plain);
        println!();

        match prompt("  Выберите действие [0-8]: ").as_str() {
            "1" => {
                handle_unlock_all();
            }
            "2" => {
                handle_patch_files_only();
            }
            "3" => {
                handle_dns_only();
            }
            "4" => handle_manual_path(),
            "5" => {
                handle_diagnostics();
            }
            "6" => {
                handle_rollback();
            }
            "7" => {
                handle_save_diagnostics(None);
            }
            "8" => {
                handle_browser_web();
            }
            "0" => {
                clear_screen();
                break;
            }
            _ => {
                println!("  {}", paint(Tone::Error, "Неверный выбор."));
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
        }
    }
}
