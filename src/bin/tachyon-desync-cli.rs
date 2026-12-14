//! Самостоятельный консольный бинарник `tachyon-desync-cli`.
//!
//! Собирается без графических зависимостей (`--no-default-features`) и использует стандартную
//! консольную подсистему ОС (в том числе на Windows — без `windows_subsystem = "windows"`).

use tachyon_desync::cli::{parse_cli_args_for_mode, run_cli_command};

fn main() -> anyhow::Result<()> {
    tachyon_desync::updater::cleanup_old_update_artifacts();
    let raw_args: Vec<String> = std::env::args().collect();
    let arg_refs: Vec<&str> = raw_args.iter().skip(1).map(String::as_str).collect();

    let cmd = match parse_cli_args_for_mode(&arg_refs, true) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Ошибка аргументов: {err}");
            eprintln!("Используйте --help для списка доступных команд.");
            std::process::exit(2);
        }
    };

    if let Err(err) = run_cli_command(cmd, true) {
        eprintln!("Ошибка: {err}");
        std::process::exit(1);
    }
    Ok(())
}
