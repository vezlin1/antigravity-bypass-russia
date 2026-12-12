mod core;
mod diagnostics;
mod doctor;
mod model_status;
mod net;
mod system;
mod ui;
mod update_check;

fn print_help() {
    println!(
        "ANTIGRAVITY-BYPASS-RUSSIA (v{})\n\
        Использование: antigravity-bypass-russia [КОМАНДА] [ОПЦИИ]\n\n\
        Команды:\n\
          unlock        Включить обход (файлы приложения и DNS)\n\
          patch-files   Патч поддерживаемых файлов [необязательный путь]\n\
          patch-cli     Патч agy без прав администратора [необязательный путь]\n\
          dns           Настройка SmartDNS / NRPT обхода\n\
          tune          Оптимизация сетевого стека TCP (Window Auto-Tuning, 512KB)\n\
          diagnostics   DNS, проверка TLS/сертификата и HTTP (без входа в аккаунт)\n\
          doctor        Автодиагностика и безопасный ремонт [--json | --fix]\n\
          report        Сохранить диагностику в JSON [необязательный каталог]\n\
          rollback      Отключить обход и восстановить сохранённые настройки\n\
          status        Отображение текущего статуса системы и выход\n\n\
        Опции:\n\
          -h, --help    Показать эту справку\n\
          -V, --version Показать версию\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    #[cfg(any(windows, unix))]
    if let Err(error) = system::user_context::initialize() {
        eprintln!("Не удалось определить профиль пользователя: {error}");
        std::process::exit(1);
    }
    let args: Vec<String> = system::env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("");
    #[cfg(windows)]
    if command == system::windows_connect_launch::FLAG {
        let parameters = system::user_context::args_os().skip(2).collect::<Vec<_>>();
        if let Err(error) = system::windows_connect_launch::run(&parameters) {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if command == "--linux-dns-apply" {
        if args.len() != 2 {
            std::process::exit(2);
        }
        if unsafe { libc::geteuid() } != 0 {
            std::process::exit(1);
        }
        if let Err(error) = net::apply_linux_dns_on_service_start() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "macos")]
    if command == "--endpoint-session" {
        if let Err(error) = core::endpoint_session::restore() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    if command == system::FORWARDER_FLAG {
        net::detach_console();
        if let Err(e) = net::run_dns_relay() {
            net::log_fatal(&e);
            std::process::exit(1);
        }
        return;
    }
    ui::init_terminal();
    if matches!(command, "-h" | "--help" | "help") {
        print_help();
        return;
    }
    if matches!(command, "-V" | "--version" | "version") {
        println!("antigravity-bypass-russia v{}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if command.is_empty() && args.len() > 1 {
        eprintln!("Лишние аргументы. См. --help");
        std::process::exit(2);
    }
    if !matches!(
        command,
        "" | "status"
            | "diagnostics"
            | "doctor"
            | "report"
            | "unlock"
            | "patch-files"
            | "patch-cli"
            | "dns"
            | "rollback"
            | "restore"
            | "tune"
            | "--tune"
    ) {
        eprintln!("Неизвестная команда: {command}");
        std::process::exit(2);
    }
    if args.len()
        > if matches!(
            command,
            "patch-files" | "patch-cli" | "rollback" | "restore" | "report" | "doctor"
        ) {
            3
        } else {
            2
        }
    {
        eprintln!("Лишние аргументы. См. --help");
        std::process::exit(2);
    }
    if command == "status" {
        ui::dashboard::print_dashboard();
        return;
    }
    if command == "doctor" {
        let option = args.get(2).map(String::as_str);
        let (json_output, apply_fixes) = match option {
            None => (false, false),
            Some("--json") => (true, false),
            Some("--fix") => (false, true),
            Some(other) => {
                eprintln!("Неизвестная опция для doctor: {other}. Используйте --json или --fix");
                std::process::exit(2);
            }
        };
        let ok = ui::menu::handle_doctor(json_output, apply_fixes);
        std::process::exit(if ok { 0 } else { 1 });
    }
    if command == "diagnostics" {
        let ok = ui::menu::handle_diagnostics();
        std::process::exit(if ok { 0 } else { 1 });
    }
    if command == "report" {
        let directory = args.get(2).map(std::path::Path::new);
        let ok = ui::menu::handle_save_diagnostics(directory);
        std::process::exit(if ok { 0 } else { 1 });
    }
    if command == "patch-cli" {
        let path = args
            .get(2)
            .map(|path| system::env::expand_env_vars(path))
            .unwrap_or_else(|| system::env::expand_env_vars("~/.local/bin/agy"));
        let target = core::detector::FoundTarget {
            path,
            kind: core::detector::TargetKind::AgyCli,
            name: "agy".into(),
        };
        match core::patcher::patch_cli_target(&target) {
            Ok(outcome) => {
                println!("{outcome}");
                return;
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
    }
    system::ensure_admin();
    if !system::check_single_instance() {
        eprintln!("Уже выполняется другая операция обходчика");
        std::process::exit(1);
    }
    let ok = match command {
        "unlock" => ui::menu::handle_unlock_all(),
        "patch-files" => ui::menu::handle_patch_files_only(),
        "dns" => ui::menu::handle_dns_only(),
        "rollback" | "restore" => ui::menu::handle_rollback(),
        "tune" | "--tune" => match net::socket::tune_os_network_stack() {
            Ok(logs) => {
                for log in logs {
                    println!("{log}");
                }
                println!("{}", net::socket::get_os_network_status());
                true
            }
            Err(e) => {
                eprintln!("{e}");
                false
            }
        },
        _ => {
            ui::run_app();
            true
        }
    };
    std::process::exit(if ok { 0 } else { 1 });
}
