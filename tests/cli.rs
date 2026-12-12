//! Smoke tests of the built program. None of them changes the system: help,
//! version and argument errors are answered before elevation or any setup.
//! CI also takes the program built for these tests for its later checks.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_antigravity-bypass-russia"))
        .env("ABR_NO_UPDATE_CHECK", "1")
        .args(args)
        .output()
        .expect("the program starts")
}

#[test]
fn help_lists_the_main_commands() {
    let output = run(&["--help"]);
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8_lossy(&output.stdout);
    for command in [
        "unlock",
        "patch-cli",
        "rollback",
        "status",
        "diagnostics",
        "doctor",
        "report",
    ] {
        assert!(help.contains(command), "--help does not mention {command}");
    }
    assert!(
        !help.contains("  speed "),
        "--help should no longer list the removed speed stub: {help}"
    );
}

#[test]
fn version_matches_the_package() {
    let output = run(&["--version"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        concat!("antigravity-bypass-russia v", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn unknown_commands_and_extra_arguments_are_refused() {
    for (args, message) in [
        (&["--no-such-command"][..], "Неизвестная команда"),
        (&["speed"][..], "Неизвестная команда"),
        (&["status", "extra"][..], "Лишние аргументы"),
        (&["", "extra"][..], "Лишние аргументы"),
        (&["doctor", "--unknown"][..], "Неизвестная опция для doctor"),
        (&["doctor", "--json", "--fix"][..], "Лишние аргументы"),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "{args:?}: {output:?}"
        );
    }
}

#[test]
fn doctor_json_emits_structured_report() {
    let output = run(&["doctor", "--json"]);
    assert!(output.status.success(), "{output:?}");
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|err| panic!("invalid JSON from `doctor --json`: {err}\n{}", String::from_utf8_lossy(&output.stdout)));
    assert_eq!(parsed["bypass_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["os"], std::env::consts::OS);
    assert_eq!(parsed["architecture"], std::env::consts::ARCH);
    assert!(parsed["healthy"].is_boolean());
    assert!(parsed["model_state"].is_string());
    assert!(parsed["findings"].is_array());
    assert!(parsed["update_available"].is_boolean());
}
