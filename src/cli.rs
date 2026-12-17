//! Единый консольный интерфейс `tachyon-desync` и `tachyon-desync-cli`.
//!
//! Используется как самостоятельным headless-бинарником `tachyon-desync-cli` (без GUI-зависимостей
//! и с консольной подсистемой на Windows), так и основным бинарником `tachyon-desync` при передаче
//! CLI-аргументов.

use crate::desync::{
    AdvancedProbeOptions, DesyncConfig, RECIPE_TITLES, all_recipe_summaries,
    calibrate_optimal_ttl_with_options, diagnose_domain, flush_persistent_cache,
    generate_domain_strategy_with_options, probe_custom_strategy_with_options, run_advanced_probe,
};
use crate::dns_resolver::{
    DnsBenchmarkState, DnsSpeedTestState, flush_dns_caches, run_dns_benchmark, run_dns_speed_test,
};
use crate::runtime::{
    AppStateConfig, CaptureMode, DesyncRuntime, resolve_app_data_dir, try_send_control_command,
};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

#[derive(Debug, PartialEq, Eq)]
pub enum CliCommand {
    Gui {
        start_minimized: bool,
        autostart: bool,
    },
    Help,
    Version {
        json: bool,
    },
    Recipes {
        json: bool,
    },
    Run {
        mode: Option<CaptureMode>,
        port: Option<u16>,
        allow_lan: bool,
        parent_pid: Option<u32>,
        config_dir: Option<PathBuf>,
        checkpoint: Option<PathBuf>,
        checkpoint_if_empty: bool,
        no_autostart: bool,
        quiet: bool,
    },
    Probe {
        domain: String,
        ip: Option<IpAddr>,
        port: u16,
        stream_192k: bool,
        verify_bytes: Option<usize>,
        pq_hello: bool,
        tls12: bool,
        quic: bool,
        sweep: bool,
        scan_all: bool,
        max_recipes: usize,
        path: Option<String>,
        method: Option<String>,
        timeout_ms: u64,
        ttl: bool,
        recipe: Option<u8>,
        json: bool,
    },
    Diagnose {
        domain: String,
        ip: Option<IpAddr>,
        port: u16,
        timeout_ms: u64,
        json: bool,
    },
    Ttl {
        domain: String,
        ip: Option<IpAddr>,
        port: u16,
        binary: bool,
        timeout_ms: u64,
        json: bool,
    },
    DnsBench {
        apply: bool,
        json: bool,
    },
    DnsSpeed {
        domains: Vec<String>,
        json: bool,
    },
    DnsFlush,
    Doctor {
        json: bool,
        config_dir: Option<PathBuf>,
    },
    Control {
        action: String,
        payload: serde_json::Value,
        json: bool,
        config_dir: Option<PathBuf>,
        offline_fallback: bool,
    },
    CheckpointExport {
        path: PathBuf,
        config_dir: Option<PathBuf>,
    },
    CheckpointImport {
        path: PathBuf,
        only_if_empty: bool,
        json: bool,
        config_dir: Option<PathBuf>,
    },
    CheckpointStatus {
        json: bool,
        config_dir: Option<PathBuf>,
    },
    ConfigExport {
        path: PathBuf,
        config_dir: Option<PathBuf>,
    },
    ConfigImport {
        path: PathBuf,
        config_dir: Option<PathBuf>,
    },
}

fn parse_capture_mode(raw: &str) -> Result<CaptureMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tun" => Ok(CaptureMode::Tun),
        "system-proxy" | "system_proxy" | "proxy" | "system" => Ok(CaptureMode::SystemProxy),
        "local-proxy" | "local_proxy" | "local" => Ok(CaptureMode::LocalProxy),
        _ => Err(format!(
            "Неизвестный режим перехвата: '{raw}'. Допустимо: tun, system-proxy, local-proxy"
        )),
    }
}

fn parse_port_value(raw: &str) -> Result<u16, String> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| format!("Некорректный порт: '{raw}'"))?;
    if port == 0 {
        return Err("Порт должен быть в диапазоне 1..=65535".to_string());
    }
    Ok(port)
}

fn parse_recipe_id(raw: &str) -> Result<u8, String> {
    let max_id = (RECIPE_TITLES.len() - 1) as u8;
    let id: u8 = raw.trim().parse().map_err(|_| {
        format!("Некорректный идентификатор рецепта: '{raw}' (ожидается 0..={max_id})")
    })?;
    if id > max_id {
        return Err(format!(
            "Идентификатор рецепта {id} вне диапазона 0..={max_id}"
        ));
    }
    Ok(id)
}

fn parse_host_and_optional_port(raw: &str) -> Result<(String, Option<u16>), String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host_part = trimmed.split('/').next().unwrap_or(trimmed).trim();
    if host_part.is_empty() {
        return Err("Укажите доменное имя или IP-адрес".to_string());
    }
    if let Some(rest) = host_part.strip_prefix('[') {
        if let Some((ip_part, after)) = rest.split_once(']') {
            if let Some(p_str) = after.strip_prefix(':') {
                let p = parse_port_value(p_str)?;
                return Ok((ip_part.to_string(), Some(p)));
            }
            return Ok((ip_part.to_string(), None));
        }
        return Err(format!("Некорректный IPv6-адрес: '{raw}'"));
    }
    if host_part.matches(':').count() == 1
        && let Some((h, p_str)) = host_part.rsplit_once(':')
    {
        let p = parse_port_value(p_str)?;
        return Ok((h.to_string(), Some(p)));
    }
    Ok((host_part.to_string(), None))
}

fn parse_flag_value<'a>(
    args: &'a [&'a str],
    idx: &mut usize,
    flag_name: &str,
) -> Result<&'a str, String> {
    let arg = args[*idx];
    if let Some((_, val)) = arg.split_once('=') {
        if val.is_empty() {
            return Err(format!("Пустое значение для флага {flag_name}"));
        }
        return Ok(val);
    }
    if *idx + 1 >= args.len() {
        return Err(format!("Ожидается значение после флага {flag_name}"));
    }
    *idx += 1;
    Ok(args[*idx])
}

fn parse_format_is_json(val: &str) -> Result<bool, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "json" => Ok(true),
        "text" | "txt" => Ok(false),
        other => Err(format!(
            "Неизвестный формат '{other}'. Допустимо: text, json"
        )),
    }
}

fn parse_control_common(
    args: &[&str],
    action: &str,
    mut payload: serde_json::Value,
    allow_limit: bool,
    allow_exit: bool,
    offline_fallback: bool,
) -> Result<CliCommand, String> {
    let mut json = false;
    let mut config_dir = None;
    let mut action_str = action.to_string();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if arg == "--json" {
            json = true;
        } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
            let val = parse_flag_value(args, &mut i, "--format")?;
            json = parse_format_is_json(val)?;
        } else if arg == "--config" || arg.starts_with("--config=") {
            let val = parse_flag_value(args, &mut i, "--config")?;
            config_dir = Some(PathBuf::from(val));
        } else if allow_limit && (arg == "--limit" || arg.starts_with("--limit=")) {
            let val = parse_flag_value(args, &mut i, "--limit")?;
            let limit: usize = val
                .trim()
                .parse()
                .map_err(|_| format!("Некорректное значение --limit: '{val}'"))?;
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("limit".to_string(), serde_json::json!(limit));
            }
        } else if allow_exit && arg == "--exit" {
            action_str = "stop_process".to_string();
        } else {
            return Err(format!("Неизвестный аргумент: '{arg}'"));
        }
        i += 1;
    }
    Ok(CliCommand::Control {
        action: action_str,
        payload,
        json,
        config_dir,
        offline_fallback,
    })
}

fn parse_single_domain_control(
    args: &[&str],
    cmd_name: &str,
    action: &str,
    offline_fallback: bool,
) -> Result<CliCommand, String> {
    let mut domain: Option<String> = None;
    let mut json = false;
    let mut config_dir = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if arg == "--json" {
            json = true;
        } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
            let val = parse_flag_value(args, &mut i, "--format")?;
            json = parse_format_is_json(val)?;
        } else if arg == "--config" || arg.starts_with("--config=") {
            let val = parse_flag_value(args, &mut i, "--config")?;
            config_dir = Some(PathBuf::from(val));
        } else if arg.starts_with('-') {
            return Err(format!("Неизвестный флаг для {cmd_name}: '{arg}'"));
        } else if domain.is_none() {
            domain = Some(arg.to_string());
        } else {
            return Err(format!("Лишний аргумент для {cmd_name}: '{arg}'"));
        }
        i += 1;
    }
    let host =
        domain.ok_or_else(|| format!("Укажите домен: tachyon-desync-cli {cmd_name} <domain>"))?;
    Ok(CliCommand::Control {
        action: action.to_string(),
        payload: serde_json::json!({ "host": host }),
        json,
        config_dir,
        offline_fallback,
    })
}

/// Разобрать аргументы командной строки. При `cli_only == true` (бинарник `tachyon-desync-cli`)
/// пустой список аргументов выводит справку вместо запуска GUI.
pub fn parse_cli_args(args: &[&str]) -> Result<CliCommand, String> {
    parse_cli_args_for_mode(args, false)
}

pub fn parse_cli_args_for_mode(args: &[&str], cli_only: bool) -> Result<CliCommand, String> {
    if args.is_empty() {
        if cli_only {
            return Ok(CliCommand::Help);
        }
        return Ok(CliCommand::Gui {
            start_minimized: false,
            autostart: true,
        });
    }

    if args.iter().any(|a| matches!(*a, "-h" | "--help" | "help")) {
        return Ok(CliCommand::Help);
    }

    if args[0] == "run"
        || args
            .iter()
            .any(|a| matches!(*a, "--headless" | "--cli" | "--run-core"))
    {
        let mut mode = None;
        let mut port = None;
        let mut allow_lan = false;
        let mut parent_pid = None;
        let mut config_dir = None;
        let mut checkpoint = None;
        let mut checkpoint_if_empty = false;
        let mut no_autostart = false;
        let mut quiet = false;
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i];
            if matches!(arg, "run" | "--headless" | "--cli" | "--run-core") {
                // Маркер консольного режима / helper-процесса ядра
            } else if arg == "--mode" || arg.starts_with("--mode=") {
                let val = parse_flag_value(args, &mut i, "--mode")?;
                mode = Some(parse_capture_mode(val)?);
            } else if arg == "-p" || arg == "--port" || arg.starts_with("--port=") {
                let val = parse_flag_value(args, &mut i, "--port")?;
                port = Some(parse_port_value(val)?);
            } else if arg == "--allow-lan" {
                allow_lan = true;
            } else if arg == "--parent-pid" || arg.starts_with("--parent-pid=") {
                let val = parse_flag_value(args, &mut i, "--parent-pid")?;
                let pid: u32 = val
                    .trim()
                    .parse()
                    .map_err(|_| format!("Некорректный --parent-pid: '{val}'"))?;
                parent_pid = Some(pid);
            } else if arg == "--config" || arg.starts_with("--config=") {
                let val = parse_flag_value(args, &mut i, "--config")?;
                config_dir = Some(PathBuf::from(val));
            } else if arg == "--checkpoint" || arg.starts_with("--checkpoint=") {
                let val = parse_flag_value(args, &mut i, "--checkpoint")?;
                checkpoint = Some(PathBuf::from(val));
            } else if arg == "--checkpoint-if-empty" {
                checkpoint_if_empty = true;
            } else if arg == "--no-autostart" {
                no_autostart = true;
            } else if arg == "-q" || arg == "--quiet" {
                quiet = true;
            } else {
                return Err(format!("Неизвестный аргумент для команды run: '{arg}'"));
            }
            i += 1;
        }
        return Ok(CliCommand::Run {
            mode,
            port,
            allow_lan,
            parent_pid,
            config_dir,
            checkpoint,
            checkpoint_if_empty,
            no_autostart,
            quiet,
        });
    }

    match args[0] {
        "-V" | "--version" | "version" => {
            let mut json = false;
            let mut i = 1usize;
            while i < args.len() {
                let arg = args[i];
                if arg == "--json" {
                    json = true;
                } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                    let val = parse_flag_value(args, &mut i, "--format")?;
                    json = parse_format_is_json(val)?;
                } else {
                    return Err(format!("Неизвестный флаг для version: '{arg}'"));
                }
                i += 1;
            }
            Ok(CliCommand::Version { json })
        }
        "recipes" | "--check-upstream" => {
            let mut json = false;
            let mut i = 1usize;
            while i < args.len() {
                let arg = args[i];
                if arg == "--json" {
                    json = true;
                } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                    let val = parse_flag_value(args, &mut i, "--format")?;
                    json = parse_format_is_json(val)?;
                } else {
                    return Err(format!("Неизвестный флаг для recipes: '{arg}'"));
                }
                i += 1;
            }
            Ok(CliCommand::Recipes { json })
        }
        "probe" => {
            let mut target_raw: Option<String> = None;
            let mut ip: Option<IpAddr> = None;
            let mut explicit_port: Option<u16> = None;
            let mut stream_192k = false;
            let mut verify_bytes: Option<usize> = None;
            let mut pq_hello = false;
            let mut tls12 = false;
            let mut quic = false;
            let mut sweep = false;
            let mut scan_all = false;
            let mut max_recipes = 12usize;
            let mut path: Option<String> = None;
            let mut method: Option<String> = None;
            let mut timeout_ms = 2500u64;
            let mut ttl = false;
            let mut recipe = None;
            let mut json = false;
            let mut i = 1usize;
            while i < args.len() {
                let arg = args[i];
                if arg == "--ip" || arg.starts_with("--ip=") {
                    let val = parse_flag_value(args, &mut i, "--ip")?;
                    ip = Some(
                        val.trim()
                            .parse::<IpAddr>()
                            .map_err(|_| format!("Некорректный IP-адрес: '{val}'"))?,
                    );
                } else if arg == "-p" || arg == "--port" || arg.starts_with("--port=") {
                    let val = parse_flag_value(args, &mut i, "--port")?;
                    explicit_port = Some(parse_port_value(val)?);
                } else if matches!(arg, "--stream-192k" | "--192k") {
                    stream_192k = true;
                } else if arg == "--verify-bytes" || arg.starts_with("--verify-bytes=") {
                    let val = parse_flag_value(args, &mut i, "--verify-bytes")?;
                    let n: usize = val
                        .trim()
                        .parse()
                        .map_err(|_| format!("Некорректное значение --verify-bytes: '{val}'"))?;
                    if !(4096..=524_288).contains(&n) {
                        return Err(
                            "--verify-bytes должен быть в диапазоне 4096..=524288".to_string()
                        );
                    }
                    verify_bytes = Some(n);
                } else if arg == "--pq-hello" {
                    pq_hello = true;
                } else if arg == "--tls12" {
                    tls12 = true;
                } else if arg == "--quic" {
                    quic = true;
                } else if arg == "--sweep" {
                    sweep = true;
                } else if arg == "--all" {
                    scan_all = true;
                } else if arg == "--max-recipes" || arg.starts_with("--max-recipes=") {
                    let val = parse_flag_value(args, &mut i, "--max-recipes")?;
                    let n: usize = val
                        .trim()
                        .parse()
                        .map_err(|_| format!("Некорректное значение --max-recipes: '{val}'"))?;
                    max_recipes = n.clamp(1, RECIPE_TITLES.len());
                    sweep = true;
                } else if arg == "--path" || arg.starts_with("--path=") {
                    let val = parse_flag_value(args, &mut i, "--path")?;
                    path = Some(val.to_string());
                } else if arg == "--method" || arg.starts_with("--method=") {
                    let val = parse_flag_value(args, &mut i, "--method")?;
                    method = Some(val.to_string());
                } else if arg == "--timeout-ms" || arg.starts_with("--timeout-ms=") {
                    let val = parse_flag_value(args, &mut i, "--timeout-ms")?;
                    timeout_ms = val
                        .trim()
                        .parse()
                        .map_err(|_| format!("Некорректный --timeout-ms: '{val}'"))?;
                } else if arg == "--ttl" {
                    ttl = true;
                } else if arg == "--recipe" || arg.starts_with("--recipe=") {
                    let val = parse_flag_value(args, &mut i, "--recipe")?;
                    recipe = Some(parse_recipe_id(val)?);
                } else if arg == "--json" {
                    json = true;
                } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                    let val = parse_flag_value(args, &mut i, "--format")?;
                    json = parse_format_is_json(val)?;
                } else if arg.starts_with('-') {
                    return Err(format!("Неизвестный флаг для probe: '{arg}'"));
                } else if target_raw.is_none() {
                    target_raw = Some(arg.to_string());
                } else {
                    return Err(format!("Лишний позиционный аргумент для probe: '{arg}'"));
                }
                i += 1;
            }
            let max_id = RECIPE_TITLES.len() - 1;
            let raw_target = target_raw.ok_or_else(|| {
                format!(
                    "Укажите домен: tachyon-desync probe <domain[:port]> [--ip <addr>] [--port 443] [--sweep|--all] [--recipe <0..{max_id}>] [--192k] [--pq-hello] [--tls12] [--quic] [--ttl] [--json]"
                )
            })?;
            let (domain, inline_port) = parse_host_and_optional_port(&raw_target)?;
            let port = explicit_port.or(inline_port).unwrap_or(443);
            Ok(CliCommand::Probe {
                domain,
                ip,
                port,
                stream_192k,
                verify_bytes,
                pq_hello,
                tls12,
                quic,
                sweep,
                scan_all,
                max_recipes,
                path,
                method,
                timeout_ms,
                ttl,
                recipe,
                json,
            })
        }
        "diagnose" => {
            let mut target_raw: Option<String> = None;
            let mut ip: Option<IpAddr> = None;
            let mut explicit_port: Option<u16> = None;
            let mut timeout_ms = 3500u64;
            let mut json = false;
            let mut i = 1usize;
            while i < args.len() {
                let arg = args[i];
                if arg == "--ip" || arg.starts_with("--ip=") {
                    let val = parse_flag_value(args, &mut i, "--ip")?;
                    ip = Some(
                        val.trim()
                            .parse::<IpAddr>()
                            .map_err(|_| format!("Некорректный IP-адрес: '{val}'"))?,
                    );
                } else if arg == "-p" || arg == "--port" || arg.starts_with("--port=") {
                    let val = parse_flag_value(args, &mut i, "--port")?;
                    explicit_port = Some(parse_port_value(val)?);
                } else if arg == "--timeout-ms" || arg.starts_with("--timeout-ms=") {
                    let val = parse_flag_value(args, &mut i, "--timeout-ms")?;
                    timeout_ms = val
                        .trim()
                        .parse()
                        .map_err(|_| format!("Некорректный --timeout-ms: '{val}'"))?;
                } else if arg == "--json" {
                    json = true;
                } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                    let val = parse_flag_value(args, &mut i, "--format")?;
                    json = parse_format_is_json(val)?;
                } else if arg.starts_with('-') {
                    return Err(format!("Неизвестный флаг для diagnose: '{arg}'"));
                } else if target_raw.is_none() {
                    target_raw = Some(arg.to_string());
                } else {
                    return Err(format!("Лишний аргумент для diagnose: '{arg}'"));
                }
                i += 1;
            }
            let raw_target = target_raw.ok_or_else(|| {
                "Укажите домен: tachyon-desync-cli diagnose <domain[:port]> [--ip <addr>] [--timeout-ms <ms>] [--json]".to_string()
            })?;
            let (domain, inline_port) = parse_host_and_optional_port(&raw_target)?;
            let port = explicit_port.or(inline_port).unwrap_or(443);
            Ok(CliCommand::Diagnose {
                domain,
                ip,
                port,
                timeout_ms,
                json,
            })
        }
        "ttl" => {
            let mut target_raw: Option<String> = None;
            let mut ip: Option<IpAddr> = None;
            let mut explicit_port: Option<u16> = None;
            let mut binary = false;
            let mut timeout_ms = 2200u64;
            let mut json = false;
            let mut i = 1usize;
            while i < args.len() {
                let arg = args[i];
                if arg == "--ip" || arg.starts_with("--ip=") {
                    let val = parse_flag_value(args, &mut i, "--ip")?;
                    ip = Some(
                        val.trim()
                            .parse::<IpAddr>()
                            .map_err(|_| format!("Некорректный IP-адрес: '{val}'"))?,
                    );
                } else if arg == "-p" || arg == "--port" || arg.starts_with("--port=") {
                    let val = parse_flag_value(args, &mut i, "--port")?;
                    explicit_port = Some(parse_port_value(val)?);
                } else if arg == "--binary" {
                    binary = true;
                } else if arg == "--timeout-ms" || arg.starts_with("--timeout-ms=") {
                    let val = parse_flag_value(args, &mut i, "--timeout-ms")?;
                    timeout_ms = val
                        .trim()
                        .parse()
                        .map_err(|_| format!("Некорректный --timeout-ms: '{val}'"))?;
                } else if arg == "--json" {
                    json = true;
                } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                    let val = parse_flag_value(args, &mut i, "--format")?;
                    json = parse_format_is_json(val)?;
                } else if arg.starts_with('-') {
                    return Err(format!("Неизвестный флаг для ttl: '{arg}'"));
                } else if target_raw.is_none() {
                    target_raw = Some(arg.to_string());
                } else {
                    return Err(format!("Лишний аргумент для ttl: '{arg}'"));
                }
                i += 1;
            }
            let raw_target = target_raw.ok_or_else(|| {
                "Укажите домен: tachyon-desync-cli ttl <domain[:port]> [--binary] [--ip <addr>] [--json]".to_string()
            })?;
            let (domain, inline_port) = parse_host_and_optional_port(&raw_target)?;
            let port = explicit_port.or(inline_port).unwrap_or(443);
            Ok(CliCommand::Ttl {
                domain,
                ip,
                port,
                binary,
                timeout_ms,
                json,
            })
        }
        "dns" => {
            if args.len() < 2 {
                return Err("Укажите подкоманду dns: bench | speed | flush".to_string());
            }
            match args[1] {
                "bench" => {
                    let mut apply = false;
                    let mut json = false;
                    for &arg in &args[2..] {
                        match arg {
                            "--apply" => apply = true,
                            "--json" => json = true,
                            _ => return Err(format!("Неизвестный флаг для dns bench: '{arg}'")),
                        }
                    }
                    Ok(CliCommand::DnsBench { apply, json })
                }
                "speed" => {
                    let mut domains = Vec::new();
                    let mut json = false;
                    for &arg in &args[2..] {
                        if arg == "--json" {
                            json = true;
                        } else if arg.starts_with('-') {
                            return Err(format!("Неизвестный флаг для dns speed: '{arg}'"));
                        } else {
                            domains.push(arg.to_string());
                        }
                    }
                    Ok(CliCommand::DnsSpeed { domains, json })
                }
                "flush" => {
                    if args.len() > 2 {
                        return Err(format!("Неизвестный аргумент для dns flush: '{}'", args[2]));
                    }
                    Ok(CliCommand::DnsFlush)
                }
                other => Err(format!(
                    "Неизвестная подкоманда dns: '{other}'. Допустимо: bench, speed, flush"
                )),
            }
        }
        "doctor" => {
            let mut json = false;
            let mut config_dir = None;
            let mut i = 1usize;
            while i < args.len() {
                let arg = args[i];
                if arg == "--json" {
                    json = true;
                } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                    let val = parse_flag_value(args, &mut i, "--format")?;
                    json = parse_format_is_json(val)?;
                } else if arg == "--config" || arg.starts_with("--config=") {
                    let val = parse_flag_value(args, &mut i, "--config")?;
                    config_dir = Some(PathBuf::from(val));
                } else {
                    return Err(format!("Неизвестный флаг для doctor: '{arg}'"));
                }
                i += 1;
            }
            Ok(CliCommand::Doctor { json, config_dir })
        }
        "status" => parse_control_common(
            &args[1..],
            "get_state",
            serde_json::json!({}),
            false,
            false,
            false,
        ),
        "flows" => parse_control_common(
            &args[1..],
            "get_state",
            serde_json::json!({ "view": "flows" }),
            false,
            false,
            false,
        ),
        "logs" => parse_control_common(
            &args[1..],
            "get_state",
            serde_json::json!({ "view": "logs", "limit": 50 }),
            true,
            false,
            false,
        ),
        "domains" => parse_control_common(
            &args[1..],
            "get_domains",
            serde_json::json!({}),
            false,
            false,
            true,
        ),
        "lists" => {
            if args.get(1).copied() == Some("sync") {
                parse_control_common(
                    &args[2..],
                    "sync_tachyon_lists",
                    serde_json::json!({}),
                    false,
                    false,
                    true,
                )
            } else {
                parse_control_common(
                    &args[1..],
                    "get_state",
                    serde_json::json!({ "view": "lists" }),
                    false,
                    false,
                    true,
                )
            }
        }
        "start" => parse_control_common(
            &args[1..],
            "start_service",
            serde_json::json!({}),
            false,
            false,
            false,
        ),
        "toggle" => parse_control_common(
            &args[1..],
            "toggle",
            serde_json::json!({}),
            false,
            false,
            false,
        ),
        "stop" => parse_control_common(
            &args[1..],
            "stop",
            serde_json::json!({}),
            false,
            true,
            false,
        ),
        "reload" => parse_control_common(
            &args[1..],
            "reload_matcher",
            serde_json::json!({}),
            false,
            false,
            false,
        ),
        "reset-brain" => parse_control_common(
            &args[1..],
            "clear_brain",
            serde_json::json!({}),
            false,
            false,
            true,
        ),
        "quic-reset" => {
            let mut domain: Option<String> = None;
            let mut json = false;
            let mut config_dir = None;
            let mut i = 1usize;
            while i < args.len() {
                let arg = args[i];
                if arg == "--json" {
                    json = true;
                } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                    let val = parse_flag_value(args, &mut i, "--format")?;
                    json = parse_format_is_json(val)?;
                } else if arg == "--config" || arg.starts_with("--config=") {
                    let val = parse_flag_value(args, &mut i, "--config")?;
                    config_dir = Some(PathBuf::from(val));
                } else if arg.starts_with('-') {
                    return Err(format!("Неизвестный флаг для quic-reset: '{arg}'"));
                } else if domain.is_none() {
                    domain = Some(arg.to_string());
                } else {
                    return Err(format!("Лишний аргумент для quic-reset: '{arg}'"));
                }
                i += 1;
            }
            let payload = match domain {
                Some(h) => serde_json::json!({ "host": h }),
                None => serde_json::json!({}),
            };
            Ok(CliCommand::Control {
                action: "reset_quic".to_string(),
                payload,
                json,
                config_dir,
                offline_fallback: true,
            })
        }
        "pin" => {
            let mut domain: Option<String> = None;
            let mut recipe_id: Option<u8> = None;
            let mut json = false;
            let mut config_dir = None;
            let mut i = 1usize;
            while i < args.len() {
                let arg = args[i];
                if arg == "--json" {
                    json = true;
                } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                    let val = parse_flag_value(args, &mut i, "--format")?;
                    json = parse_format_is_json(val)?;
                } else if arg == "--config" || arg.starts_with("--config=") {
                    let val = parse_flag_value(args, &mut i, "--config")?;
                    config_dir = Some(PathBuf::from(val));
                } else if arg.starts_with('-') {
                    return Err(format!("Неизвестный флаг для pin: '{arg}'"));
                } else if domain.is_none() {
                    domain = Some(arg.to_string());
                } else if recipe_id.is_none() {
                    recipe_id = Some(parse_recipe_id(arg)?);
                } else {
                    return Err(format!("Лишний аргумент для pin: '{arg}'"));
                }
                i += 1;
            }
            let max_id = RECIPE_TITLES.len() - 1;
            let host = domain.ok_or_else(|| {
                "Укажите домен и рецепт: tachyon-desync pin <domain> <recipe_id>".to_string()
            })?;
            let id = recipe_id.ok_or_else(|| {
                format!("Укажите идентификатор рецепта (0..={max_id}): tachyon-desync pin <domain> <recipe_id>")
            })?;
            Ok(CliCommand::Control {
                action: "pin_domain".to_string(),
                payload: serde_json::json!({ "host": host, "recipe_id": id }),
                json,
                config_dir,
                offline_fallback: true,
            })
        }
        "unpin" => parse_single_domain_control(&args[1..], "unpin", "unpin_domain", true),
        "unban" => parse_single_domain_control(&args[1..], "unban", "unban_domain", true),
        "relearn" => {
            parse_single_domain_control(&args[1..], "relearn", "remove_learned_domain", true)
        }
        "checkpoint" => {
            if args.len() < 2 {
                return Err(
                    "Укажите подкоманду checkpoint: export <path> | import <path> [--if-empty] | status"
                        .to_string(),
                );
            }
            match args[1] {
                "export" => {
                    let mut path: Option<PathBuf> = None;
                    let mut config_dir = None;
                    let mut i = 2usize;
                    while i < args.len() {
                        let arg = args[i];
                        if arg == "--config" || arg.starts_with("--config=") {
                            let val = parse_flag_value(args, &mut i, "--config")?;
                            config_dir = Some(PathBuf::from(val));
                        } else if arg.starts_with('-') {
                            return Err(format!("Неизвестный флаг для checkpoint export: '{arg}'"));
                        } else if path.is_none() {
                            path = Some(PathBuf::from(arg));
                        } else {
                            return Err(format!("Лишний аргумент для checkpoint export: '{arg}'"));
                        }
                        i += 1;
                    }
                    let file_path = path.ok_or_else(|| {
                        "Укажите путь к файлу: tachyon-desync-cli checkpoint export <path>"
                            .to_string()
                    })?;
                    Ok(CliCommand::CheckpointExport {
                        path: file_path,
                        config_dir,
                    })
                }
                "import" => {
                    let mut path: Option<PathBuf> = None;
                    let mut only_if_empty = false;
                    let mut json = false;
                    let mut config_dir = None;
                    let mut i = 2usize;
                    while i < args.len() {
                        let arg = args[i];
                        if arg == "--if-empty" {
                            only_if_empty = true;
                        } else if arg == "--json" {
                            json = true;
                        } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                            let val = parse_flag_value(args, &mut i, "--format")?;
                            json = parse_format_is_json(val)?;
                        } else if arg == "--config" || arg.starts_with("--config=") {
                            let val = parse_flag_value(args, &mut i, "--config")?;
                            config_dir = Some(PathBuf::from(val));
                        } else if arg.starts_with('-') {
                            return Err(format!("Неизвестный флаг для checkpoint import: '{arg}'"));
                        } else if path.is_none() {
                            path = Some(PathBuf::from(arg));
                        } else {
                            return Err(format!("Лишний аргумент для checkpoint import: '{arg}'"));
                        }
                        i += 1;
                    }
                    let file_path = path.ok_or_else(|| {
                        "Укажите путь к файлу: tachyon-desync-cli checkpoint import <path> [--if-empty]"
                            .to_string()
                    })?;
                    Ok(CliCommand::CheckpointImport {
                        path: file_path,
                        only_if_empty,
                        json,
                        config_dir,
                    })
                }
                "status" => {
                    let mut json = false;
                    let mut config_dir = None;
                    let mut i = 2usize;
                    while i < args.len() {
                        let arg = args[i];
                        if arg == "--json" {
                            json = true;
                        } else if arg == "-f" || arg == "--format" || arg.starts_with("--format=") {
                            let val = parse_flag_value(args, &mut i, "--format")?;
                            json = parse_format_is_json(val)?;
                        } else if arg == "--config" || arg.starts_with("--config=") {
                            let val = parse_flag_value(args, &mut i, "--config")?;
                            config_dir = Some(PathBuf::from(val));
                        } else {
                            return Err(format!("Неизвестный флаг для checkpoint status: '{arg}'"));
                        }
                        i += 1;
                    }
                    Ok(CliCommand::CheckpointStatus { json, config_dir })
                }
                other => Err(format!(
                    "Неизвестная подкоманда checkpoint: '{other}'. Допустимо: export, import, status"
                )),
            }
        }
        "config" => {
            if args.len() < 2 {
                return Err("Укажите подкоманду config: export <path> | import <path>".to_string());
            }
            let sub = args[1];
            if !matches!(sub, "export" | "import") {
                return Err(format!(
                    "Неизвестная подкоманда config: '{sub}'. Допустимо: export, import"
                ));
            }
            let mut path: Option<PathBuf> = None;
            let mut config_dir = None;
            let mut i = 2usize;
            while i < args.len() {
                let arg = args[i];
                if arg == "--config" || arg.starts_with("--config=") {
                    let val = parse_flag_value(args, &mut i, "--config")?;
                    config_dir = Some(PathBuf::from(val));
                } else if arg.starts_with('-') {
                    return Err(format!("Неизвестный флаг для config {sub}: '{arg}'"));
                } else if path.is_none() {
                    path = Some(PathBuf::from(arg));
                } else {
                    return Err(format!("Лишний аргумент для config {sub}: '{arg}'"));
                }
                i += 1;
            }
            let file_path = path.ok_or_else(|| {
                format!("Укажите путь к файлу: tachyon-desync config {sub} <path>")
            })?;
            if sub == "export" {
                Ok(CliCommand::ConfigExport {
                    path: file_path,
                    config_dir,
                })
            } else {
                Ok(CliCommand::ConfigImport {
                    path: file_path,
                    config_dir,
                })
            }
        }
        _ => {
            if cli_only {
                return Err(format!("Неизвестная команда или флаг: '{}'", args[0]));
            }
            let mut start_minimized = false;
            let mut autostart = true;
            for &arg in args {
                match arg {
                    "--minimized" | "--tray" => start_minimized = true,
                    "--no-autostart" => autostart = false,
                    _ => return Err(format!("Неизвестная команда или флаг: '{arg}'")),
                }
            }
            Ok(CliCommand::Gui {
                start_minimized,
                autostart,
            })
        }
    }
}

pub fn print_help(cli_only: bool) {
    let bin = if cli_only {
        "tachyon-desync-cli"
    } else {
        "tachyon-desync"
    };
    let max_recipe = RECIPE_TITLES.len() - 1;
    let recipes_count = RECIPE_TITLES.len();
    let gui_section = if cli_only {
        ""
    } else {
        "\nОпции GUI:\n  --minimized, --tray          Запустить свёрнутым в системный трей\n  --no-autostart               Не запускать захват трафика автоматически при старте\n"
    };
    println!(
        "\
{bin} {} — автономный клиент адаптивной десинхронизации пакетов ({recipes_count} рецептов)

Использование:
  {bin} <команда> [опции]
{gui_section}
Запуск фонового движка:
  run | --headless | --cli | --run-core  Консольный режим без GUI
    --mode <tun|system-proxy|local-proxy>  Переопределить режим перехвата
    -p, --port <1..65535>                  Переопределить порт локального прокси
    --allow-lan                            Слушать на 0.0.0.0 вместо 127.0.0.1
    --config <dir>                         Каталог конфигурации (по умолчанию системный)
    --checkpoint <path>                    Импортировать чекпоинт адаптивки на старте
    --checkpoint-if-empty                  Применять чекпоинт только при пустом кэше
    --parent-pid <pid>                     Завершиться при выходе родительского процесса
    --no-autostart                         Не запускать перехват автоматически
    -q, --quiet                            Минимальный консольный вывод

Диагностика и зонды:
  probe <domain[:port]>        Проверка адаптивных рецептов (TLS 1.3 / PQ / TLS 1.2 / QUIC)
    --ip <addr>                            Переопределить целевой IP-адрес
    -p, --port <N>                         Порт назначения (по умолчанию 443)
    --sweep                                Проверить топ-кандидатов адаптивки
    --all                                  Проверить все {recipes_count} рецептов
    --max-recipes <N>                      Лимит рецептов для --sweep (по умолчанию 12)
    --recipe <0..{max_recipe}>                       Проверить конкретный рецепт
    --192k | --stream-192k                 Проверка потока > 192 КиБ
    --verify-bytes <4096..524288>          Пользовательский порог верификации в байтах
    --pq-hello                             Использовать 2-пакетный PQ TLS 1.3 ClientHello
    --tls12                                Зонд рукопожатия TLS 1.2
    --quic                                 Зонд QUIC Initial по UDP
    --path <uri> / --method <verb>         Пользовательский HTTP-запрос зонда
    --ttl                                  Дополнительно выполнить авто-калибровку TTL
    --timeout-ms <ms>                      Таймаут одной пробы (по умолчанию 2500)
    --json | -f <text|json>                Формат вывода
  diagnose <domain[:port]>     Комплексный диагноз маршрута, TLS/QUIC и границы TTL
    --ip <addr> [-p <N>] [--timeout-ms <ms>] [--json]
  ttl <domain[:port]>          Калибровка рабочего TTL (--binary для бинарного поиска)
    --ip <addr> [-p <N>] [--binary] [--timeout-ms <ms>] [--json]
  recipes | --check-upstream [--json]      Список {recipes_count} адаптивных рецептов ядра
  doctor [--json] [--config <dir>]         Диагностический отчёт окружения

Адаптивная база и чекпоинты:
  domains [--json] [--config <dir>]        Таблица обученных доменов AdaptiveBrain
  pin <domain> <0..{max_recipe}> [--json]            Закрепить рецепт для домена
  unpin <domain> [--json]                  Снять закрепление рецепта с домена
  unban <domain> [--json]                  Снять маску ограничений рецептов для домена
  relearn <domain> [--json]                Удалить домен из кэша для переобучения
  reset-brain [--json]                     Полностью очистить кэш адаптивного подбора
  quic-reset [domain] [--json]             Сбросить состояние отказов QUIC
  checkpoint export <path> [--config <dir>]          Экспортировать SHA-256 чекпоинт адаптивки
  checkpoint import <path> [--if-empty] [--json]     Проверить и импортировать чекпоинт
  checkpoint status [--json] [--config <dir>]        Статус и ревизия чекпоинтов

Управление процессом, списками, DNS и конфигом:
  status [--json] [--config <dir>]         Состояние работающего процесса
  flows [--json] [--config <dir>]          Активные и недавние сетевые потоки
  logs [--limit N] [--json] [--config <dir>]  Последние записи журнала событий
  lists [sync] [--json] [--config <dir>]   Списки доменов и синхронизация .trs
  start | toggle [--json] [--config <dir>] Запустить или переключить перехват
  stop [--exit] [--json] [--config <dir>]  Остановить перехват (или завершить процесс с --exit)
  reload [--json] [--config <dir>]         Перезагрузить списки и правила десинхронизации
  dns bench [--apply] [--json]             Бенчмарк доступных DNS-серверов (UDP/DoT/DoH)
  dns speed [domains...] [--json]          Многодоменный тест скорости текущих DNS
  dns flush                                Очистить локальный кэш DNS
  config export <path> [--config <dir>]    Экспортировать state.json в файл
  config import <path> [--config <dir>]    Проверить и импортировать state.json из файла
  version | -V | --version [--json]        Версия и количество рецептов
  help | -h | --help                       Показать эту справку",
        env!("CARGO_PKG_VERSION")
    );
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn send_control_with_fallback(
    dir: &Path,
    action: &str,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let clean_payload = if action == "get_state" {
        serde_json::json!({})
    } else {
        payload.clone()
    };
    let resp = try_send_control_command(dir, action, clean_payload.clone())?;
    if resp.get("error").is_some() {
        let fallback_action = match action {
            "toggle" => Some("toggle_running"),
            "stop" => Some("stop_service"),
            "start" => Some("start_service"),
            "pin_domain" => Some("pin_domain_recipe"),
            "reload_matcher" => Some("get_state"),
            _ => None,
        };
        if let Some(alt) = fallback_action {
            return try_send_control_command(dir, alt, clean_payload);
        }
    }
    Ok(resp)
}

fn run_offline_control_action(
    dir: &Path,
    action: &str,
    payload: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let tokio_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let resp = tokio_rt.block_on(async {
        let rt = DesyncRuntime::new_with_data_dir(dir.to_path_buf());
        let out = rt.handle_ipc_action(action, payload.clone()).await;
        flush_persistent_cache();
        out
    });
    Ok(resp)
}

fn print_control_response(
    action: &str,
    payload: &serde_json::Value,
    resp: &serde_json::Value,
    json: bool,
) -> anyhow::Result<()> {
    if let Some(err) = resp.get("error").and_then(|v| v.as_str()) {
        if json {
            println!("{}", serde_json::to_string_pretty(resp)?);
            std::process::exit(1);
        }
        anyhow::bail!("{err}");
    }

    let view = payload.get("view").and_then(|v| v.as_str());
    if json {
        match view {
            Some("flows") => {
                let flows = resp
                    .get("live_flows")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([]));
                println!("{}", serde_json::to_string_pretty(&flows)?);
            }
            Some("logs") => {
                let limit = payload.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
                let logs = resp
                    .get("logs")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        let start = arr.len().saturating_sub(limit);
                        serde_json::Value::Array(arr[start..].to_vec())
                    })
                    .unwrap_or_else(|| serde_json::json!([]));
                println!("{}", serde_json::to_string_pretty(&logs)?);
            }
            Some("lists") => {
                let lists = resp
                    .pointer("/config/lists")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([]));
                println!("{}", serde_json::to_string_pretty(&lists)?);
            }
            _ => {
                println!("{}", serde_json::to_string_pretty(resp)?);
            }
        }
        return Ok(());
    }

    match (action, view) {
        ("get_state", Some("flows")) => {
            let flows = resp
                .get("live_flows")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if flows.is_empty() {
                println!("Активных или недавних потоков нет.");
                return Ok(());
            }
            println!(
                "{:<6} {:<5} {:<18} {:<28} {:<22} {:<12} {:>10} {:>10} STATE",
                "ID", "PROTO", "APP", "HOST", "DST", "ACTION", "TX", "RX"
            );
            for f in flows {
                let id = f.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                let proto = f.get("proto").and_then(|v| v.as_str()).unwrap_or("-");
                let app = f.get("app_name").and_then(|v| v.as_str()).unwrap_or("-");
                let host = f.get("host").and_then(|v| v.as_str()).unwrap_or("-");
                let dst = f.get("dst_addr").and_then(|v| v.as_str()).unwrap_or("-");
                let act = f.get("action").and_then(|v| v.as_str()).unwrap_or("-");
                let tx = format_bytes(f.get("tx_bytes").and_then(|v| v.as_u64()).unwrap_or(0));
                let rx = format_bytes(f.get("rx_bytes").and_then(|v| v.as_u64()).unwrap_or(0));
                let active = if f.get("active").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "ACTIVE"
                } else {
                    "CLOSED"
                };
                println!(
                    "{id:<6} {proto:<5} {app:<18.18} {host:<28.28} {dst:<22.22} {act:<12.12} {tx:>10} {rx:>10} {active}"
                );
            }
        }
        ("get_state", Some("logs")) => {
            let limit = payload.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
            let logs = resp
                .get("logs")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if logs.is_empty() {
                println!("Журнал событий пуст.");
                return Ok(());
            }
            let start = logs.len().saturating_sub(limit);
            for entry in &logs[start..] {
                let ts = entry.get("ts_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                let lvl = entry
                    .get("level")
                    .and_then(|v| v.as_str())
                    .unwrap_or("info");
                let cat = entry
                    .get("category")
                    .and_then(|v| v.as_str())
                    .unwrap_or("sys");
                let msg = entry.get("message").and_then(|v| v.as_str()).unwrap_or("");
                println!("[{ts}] [{lvl:<5}] [{cat}] {msg}");
            }
        }
        ("get_state", Some("lists")) => {
            let lists = resp
                .pointer("/config/lists")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if lists.is_empty() {
                println!("Список групп пуст.");
                return Ok(());
            }
            println!(
                "{:<16} {:<6} {:<24} {:<16} {:>7}",
                "ID", "STATE", "NAME", "STRATEGY", "DOMAINS"
            );
            for item in lists {
                let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("-");
                let en = if item
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    "ON"
                } else {
                    "OFF"
                };
                let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("-");
                let strat = item
                    .get("strategy")
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string());
                let doms = item
                    .get("domains")
                    .and_then(|v| v.as_array())
                    .map_or(0, Vec::len);
                println!("{id:<16.16} {en:<6} {name:<24.24} {strat:<16.16} {doms:>7}");
            }
        }
        ("sync_tachyon_lists", _) => {
            println!("Списки доменов синхронизированы.");
        }
        ("get_domains", _) => {
            let domains = resp
                .get("domains")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if domains.is_empty() {
                println!("Обученных доменов в кэше AdaptiveBrain пока нет.");
                return Ok(());
            }
            println!(
                "{:<30} {:<4} {:<6} {:<5} {:<5} {:<16} RECIPE",
                "HOST", "REC", "32K", "FAIL", "BAN", "TIER"
            );
            for d in domains {
                let host = d.get("host").and_then(|v| v.as_str()).unwrap_or("-");
                let rid = d.get("recipe_id").and_then(|v| v.as_u64()).unwrap_or(0);
                let verified = if d.get("verified").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "YES"
                } else {
                    "NO"
                };
                let fails = d.get("failures").and_then(|v| v.as_u64()).unwrap_or(0);
                let bans = d.get("banned_count").and_then(|v| v.as_u64()).unwrap_or(0);
                let tier = d.get("tier").and_then(|v| v.as_str()).unwrap_or("-");
                let title = d
                    .get("recipe_title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                println!(
                    "{host:<30.30} #{rid:02}  {verified:<6} {fails:<5} {bans:<5} {tier:<16.16} {title}"
                );
            }
        }
        ("get_state", _) => {
            let running = resp
                .get("running")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let active_mode = resp
                .get("active_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let uptime = resp.get("uptime_sec").and_then(|v| v.as_u64()).unwrap_or(0);
            let active_conn = resp
                .get("active_connections")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let total_conn = resp
                .get("total_connections")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let desynced_conn = resp
                .get("desynced_connections")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let tx = format_bytes(resp.get("tx_bytes").and_then(|v| v.as_u64()).unwrap_or(0));
            let rx = format_bytes(resp.get("rx_bytes").and_then(|v| v.as_u64()).unwrap_or(0));
            let port = resp
                .pointer("/config/listen_port")
                .and_then(|v| v.as_u64())
                .unwrap_or(7897);
            let dns_proto = resp
                .pointer("/dns_status/protocol")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let dns_primary = resp
                .pointer("/dns_status/active_primary")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let learned_cnt = resp
                .get("learned_domains")
                .and_then(|v| v.as_array())
                .map_or(0, Vec::len);
            println!(
                "Состояние:    {}",
                if running {
                    "Запущен"
                } else {
                    "Остановлен"
                }
            );
            println!("Режим:        {active_mode} (порт {port})");
            if resp
                .pointer("/tun_status/configured")
                .and_then(|v| v.as_bool())
                == Some(true)
            {
                let tun_ready = resp
                    .pointer("/tun_status/ready")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let tun_fallback = resp
                    .pointer("/tun_status/fallback_mode")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let tun_iface = resp
                    .pointer("/tun_status/interface_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                let tun_err = resp
                    .pointer("/tun_status/last_error")
                    .and_then(|v| v.as_str());
                if tun_ready {
                    println!("TUN:          активен ({tun_iface})");
                } else if tun_fallback {
                    match tun_err {
                        Some(err) => println!("TUN:          фоллбэк ({tun_iface}): {err}"),
                        None => println!("TUN:          фоллбэк ({tun_iface})"),
                    }
                } else {
                    println!("TUN:          инициализация ({tun_iface})");
                }
            }
            println!("Время работы: {uptime} с");
            println!(
                "Соединения:   активных={active_conn}, всего={total_conn}, десинк={desynced_conn}"
            );
            println!("Трафик:       TX {tx} / RX {rx}");
            println!("DNS:          {dns_proto} ({dns_primary})");
            println!(
                "Адаптивка:    обучено доменов={learned_cnt}, рецептов={}",
                RECIPE_TITLES.len()
            );
        }
        ("start_service" | "start", _) => {
            let active_mode = resp
                .get("active_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            println!("Перехват трафика запущен ({active_mode}).");
        }
        ("toggle", _) => {
            let running = resp
                .get("running")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let active_mode = resp
                .get("active_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            println!(
                "Переключение выполнено: {} ({active_mode})",
                if running {
                    "Запущен"
                } else {
                    "Остановлен"
                }
            );
        }
        ("stop", _) => println!("Перехват трафика остановлен."),
        ("stop_process", _) => println!("Процесс Tachyon Desync завершён."),
        ("reload_matcher", _) => println!("Матчер списков и конфигурация обновлены."),
        ("pin_domain", _) => {
            let host = payload.get("host").and_then(|v| v.as_str()).unwrap_or("-");
            let rid = payload
                .get("recipe_id")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            println!("Для домена {host} закреплён рецепт #{rid:02}.");
        }
        ("unpin_domain", _) => {
            let host = payload.get("host").and_then(|v| v.as_str()).unwrap_or("-");
            println!("Снято закрепление рецепта для домена {host}.");
        }
        ("unban_domain", _) => {
            let host = payload.get("host").and_then(|v| v.as_str()).unwrap_or("-");
            println!("Снята маска ограничений рецептов для домена {host}.");
        }
        ("remove_learned_domain", _) => {
            let host = payload.get("host").and_then(|v| v.as_str()).unwrap_or("-");
            println!("Домен {host} удалён из кэша и переведён в режим переобучения.");
        }
        ("clear_brain", _) => println!("Кэш адаптивного подбора полностью очищен."),
        ("reset_quic", _) => {
            if let Some(msg) = resp.get("message").and_then(|v| v.as_str()) {
                println!("{msg}.");
            } else {
                println!("Состояние отказов QUIC сброшено.");
            }
        }
        _ => println!("{}", serde_json::to_string_pretty(resp)?),
    }

    Ok(())
}

fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            let _ = CloseHandle(handle);
            ok != 0 && exit_code == STILL_ACTIVE
        }
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        true
    }
}

pub fn run_cli_command(cmd: CliCommand, cli_only: bool) -> anyhow::Result<()> {
    match cmd {
        CliCommand::Help => {
            print_help(cli_only);
            Ok(())
        }
        CliCommand::Version { json } => {
            let bin = if cli_only {
                "tachyon-desync-cli"
            } else {
                "tachyon-desync"
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "name": bin,
                        "version": env!("CARGO_PKG_VERSION"),
                        "gui_feature": cfg!(feature = "gui"),
                        "recipes_count": all_recipe_summaries().len(),
                    }))?
                );
            } else {
                println!("{bin} {}", env!("CARGO_PKG_VERSION"));
            }
            Ok(())
        }
        CliCommand::Recipes { json } => {
            let recipes = all_recipe_summaries();
            if json {
                let items: Vec<serde_json::Value> = recipes
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "id": r.id,
                            "code": r.code,
                            "title": r.title,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                println!(
                    "tachyon-desync {}: синхронизировано {} адаптивных рецептов ядра:",
                    env!("CARGO_PKG_VERSION"),
                    recipes.len()
                );
                for r in recipes {
                    println!("  #{:02} [{}] -> {}", r.id, r.code, r.title);
                }
            }
            Ok(())
        }
        CliCommand::Run {
            mode,
            port,
            allow_lan,
            parent_pid,
            config_dir,
            checkpoint,
            checkpoint_if_empty,
            no_autostart,
            quiet,
        } => {
            crate::proxy::install_crash_guard();
            let tokio_rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;

            tokio_rt.block_on(async move {
                let rt = match config_dir {
                    Some(dir) => DesyncRuntime::new_with_data_dir(dir),
                    None => DesyncRuntime::new(),
                };
                if let Some(cp_path) = checkpoint {
                    match std::fs::read(&cp_path) {
                        Ok(raw) => {
                            match crate::desync::import_adaptive_checkpoint_bytes(
                                &raw,
                                checkpoint_if_empty,
                            ) {
                                Ok(rep) => {
                                    if !quiet {
                                        println!(
                                            "Чекпоинт загружен из {} (applied={}, domains={}, subnets={})",
                                            cp_path.display(),
                                            rep.applied,
                                            rep.domains,
                                            rep.subnets
                                        );
                                    }
                                }
                                Err(e) => {
                                    eprintln!("Предупреждение: ошибка импорта чекпоинта: {e}");
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "Предупреждение: не удалось прочитать чекпоинт {}: {e}",
                                cp_path.display()
                            );
                        }
                    }
                }
                if let Err(e) = rt.start_control_server().await {
                    eprintln!("Предупреждение: не удалось запустить control-IPC: {e}");
                }
                rt.apply_cli_overrides_ext(mode, port, allow_lan.then_some(true))
                    .await;
                if !no_autostart && let Err(e) = rt.start().await {
                    eprintln!("Ошибка запуска перехвата: {e}");
                }
                let snap = rt.snapshot().await;
                if !quiet {
                    println!(
                        "Tachyon Desync запущен в консольном режиме (режим: {}, порт: {}, рецептов: {}, Ctrl+C для остановки)",
                        snap.active_mode,
                        snap.config.listen_port,
                        RECIPE_TITLES.len()
                    );
                }
                let ctrl = tokio::signal::ctrl_c();
                tokio::pin!(ctrl);
                loop {
                    tokio::select! {
                        _ = &mut ctrl => break,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {
                            if rt.is_control_stopped() {
                                break;
                            }
                            if let Some(ppid) = parent_pid && !is_process_alive(ppid) {
                                break;
                            }
                        }
                    }
                }
                rt.stop().await;
            });
            Ok(())
        }
        CliCommand::Probe {
            domain,
            ip,
            port,
            stream_192k,
            verify_bytes,
            pq_hello,
            tls12,
            quic,
            sweep,
            scan_all,
            max_recipes,
            path,
            method,
            timeout_ms,
            ttl,
            recipe,
            json,
        } => {
            let tokio_rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;

            tokio_rt.block_on(async move {
                let _rt = DesyncRuntime::new();
                let ttl_report = if ttl {
                    Some(
                        calibrate_optimal_ttl_with_options(&domain, ip, port, true, timeout_ms)
                            .await?,
                    )
                } else {
                    None
                };

                let use_advanced = ip.is_some()
                    || verify_bytes.is_some()
                    || pq_hello
                    || tls12
                    || quic
                    || sweep
                    || path.is_some()
                    || method.is_some();

                if use_advanced {
                    let adv = run_advanced_probe(&AdvancedProbeOptions {
                        domain: domain.clone(),
                        ip_override: ip,
                        port,
                        recipe_id: recipe,
                        sweep: sweep || !scan_all,
                        max_recipes: if scan_all {
                            RECIPE_TITLES.len()
                        } else {
                            max_recipes
                        },
                        stream_192k,
                        verify_bytes,
                        pq_hello,
                        tls12,
                        quic,
                        path,
                        method,
                        timeout_ms,
                    })
                    .await?;
                    flush_persistent_cache();

                    if json {
                        if let Some(tr) = ttl_report {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "report": adv,
                                    "ttl": tr,
                                }))?
                            );
                        } else {
                            println!("{}", serde_json::to_string_pretty(&adv)?);
                        }
                    } else {
                        println!(
                            "Домен: {} ({}) [протокол: {}]",
                            adv.domain, adv.resolved_ip, adv.protocol
                        );
                        println!(
                            "{:<4} {:<6} {:>7} {:>8} {:<12} RECIPE",
                            "ID", "STATUS", "RTT", "RX", "REASON"
                        );
                        for e in &adv.entries {
                            let id_str = e
                                .recipe_id
                                .map(|id| format!("#{id:02}"))
                                .unwrap_or_else(|| " -- ".to_string());
                            let status = if e.ok { "OK" } else { "FAIL" };
                            let reason = if e.block_reason.is_empty() {
                                "-"
                            } else {
                                e.block_reason.as_str()
                            };
                            let rx = format_bytes(e.rx_wire_bytes as u64);
                            println!(
                                "{id_str:<4} {status:<6} {:>4} ms {rx:>8} {reason:<12} {}",
                                e.rtt_ms, e.recipe_title
                            );
                        }
                        if let Some(best) = adv.best_recipe_id {
                            println!(
                                "\nИтог: прошло {}/{}, лучший рецепт #{:02}.",
                                adv.passed_count, adv.total_tested, best
                            );
                        } else {
                            println!(
                                "\nИтог: прошло {}/{} проверок.",
                                adv.passed_count, adv.total_tested
                            );
                        }
                        if let Some(tr) = ttl_report {
                            print_ttl_report(&tr);
                        }
                    }
                    return Ok::<(), anyhow::Error>(());
                }

                let report = if let Some(rid) = recipe {
                    let cfg = DesyncConfig::from_recipe_id(rid);
                    probe_custom_strategy_with_options(&domain, port, &cfg, timeout_ms, stream_192k)
                        .await?
                } else {
                    generate_domain_strategy_with_options(
                        &domain,
                        port,
                        scan_all || !sweep,
                        timeout_ms.min(2500),
                        stream_192k,
                    )
                    .await?
                };
                flush_persistent_cache();

                if json {
                    if let Some(tr) = ttl_report {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "report": report,
                                "ttl": tr,
                            }))?
                        );
                    } else {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    }
                } else {
                    println!("Домен: {} ({})", report.domain, report.resolved_ip);
                    println!(
                        "{:<4} {:<6} {:>7} {:<12} RECIPE",
                        "ID", "STATUS", "RTT", "REASON"
                    );
                    for r in &report.results {
                        let status = if r.ok { "OK" } else { "FAIL" };
                        let reason = if r.block_reason.is_empty() {
                            "-"
                        } else {
                            r.block_reason.as_str()
                        };
                        println!(
                            "#{:02}  {:<6} {:>4} ms {:<12} {}",
                            r.recipe_id, status, r.rtt_ms, reason, r.recipe_title
                        );
                    }
                    println!("\nИтог: {}", report.diagnosis);
                    if let Some(tr) = ttl_report {
                        print_ttl_report(&tr);
                    }
                }
                Ok::<(), anyhow::Error>(())
            })
        }
        CliCommand::Diagnose {
            domain,
            ip,
            port,
            timeout_ms,
            json,
        } => {
            let tokio_rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;
            tokio_rt.block_on(async move {
                let _rt = DesyncRuntime::new();
                let rep = diagnose_domain(&domain, ip, port, timeout_ms).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!("Диагностика маршрута: {} ({})", rep.domain, rep.resolved_ip);
                    println!(
                        "TCP:          {}",
                        if rep.tcp_connect_ok { "OK" } else { "FAIL" }
                    );
                    println!("TLS 1.3:      {}", rep.direct_tls13_status);
                    println!("TLS 1.2:      {}", rep.direct_tls12_status);
                    println!(
                        "Контроль SNI: {}",
                        if rep.control_sni_ok { "OK" } else { "FAIL" }
                    );
                    if let Some(no_sni) = rep.no_sni_ok {
                        println!("Без SNI:      {}", if no_sni { "OK" } else { "FAIL" });
                    }
                    println!("QUIC UDP:     {}", if rep.quic_ok { "OK" } else { "FAIL" });
                    println!("Тип фильтра:  {} ({})", rep.block_type, rep.archetype);
                    if let Some(hops) = rep.dpi_hops {
                        println!("Граница TTL:  {hops} хоп(ов)");
                    }
                    if rep.forged_rst {
                        println!("Признаки RST: обнаружен поддельный сброс TCP");
                    }
                    if !rep.recommended_recipes.is_empty() {
                        println!("Рекомендации: {}", rep.recommended_recipes.join(", "));
                    }
                    println!("RTT:          {} ms", rep.rtt_ms);
                    println!("Итог:         {}", rep.summary);
                }
                Ok::<(), anyhow::Error>(())
            })
        }
        CliCommand::Ttl {
            domain,
            ip,
            port,
            binary,
            timeout_ms,
            json,
        } => {
            let tokio_rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;
            tokio_rt.block_on(async move {
                let _rt = DesyncRuntime::new();
                let tr = calibrate_optimal_ttl_with_options(&domain, ip, port, binary, timeout_ms)
                    .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&tr)?);
                } else {
                    print_ttl_report(&tr);
                }
                Ok::<(), anyhow::Error>(())
            })
        }
        CliCommand::DnsBench { apply, json } => {
            let tokio_rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;

            tokio_rt.block_on(async move {
                let rt = DesyncRuntime::new();
                let snap = rt.snapshot().await;
                let shared_state = Arc::new(std::sync::Mutex::new(DnsBenchmarkState::default()));
                let cancel = Arc::new(AtomicBool::new(false));
                let rec = run_dns_benchmark(
                    shared_state.clone(),
                    cancel,
                    snap.config.custom_global_config,
                )
                .await;

                if apply && let Some(ref r) = rec {
                    let rec_val = serde_json::json!(r);
                    if try_send_control_command(
                        &resolve_app_data_dir(),
                        "apply_dns_recommendation",
                        rec_val.clone(),
                    )
                    .is_err()
                    {
                        let _ = rt
                            .handle_ipc_action("apply_dns_recommendation", rec_val)
                            .await;
                    }
                }

                let state = shared_state.lock().map(|g| g.clone()).unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&state)?);
                } else {
                    println!(
                        "{:<16} {:<10} {:<24} {:>8} {:>6} {:>7} RATING",
                        "PROVIDER", "PROTO", "ADDRESS", "LATENCY", "LOSS", "SCORE"
                    );
                    for row in &state.results {
                        println!(
                            "{:<16.16} {:<10} {:<24.24} {:>5} ms {:>5}% {:>7} {}",
                            row.provider,
                            row.protocol.label_en(),
                            row.address,
                            row.latency_ms,
                            row.loss_pct,
                            row.score,
                            row.rating
                        );
                    }
                    if let Some(ref r) = state.recommendation {
                        println!(
                            "\nРекомендация: {} [{}] — {}",
                            r.protocol.label_en(),
                            r.servers.join(", "),
                            r.reason_ru
                        );
                        if apply {
                            println!("Рекомендованные настройки DNS применены.");
                        }
                    }
                }
                Ok::<(), anyhow::Error>(())
            })
        }
        CliCommand::DnsSpeed { domains, json } => {
            let tokio_rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;

            tokio_rt.block_on(async move {
                let rt = DesyncRuntime::new();
                let snap = rt.snapshot().await;
                let mut dns_settings = snap.config.dns;
                if !domains.is_empty() {
                    dns_settings.speed_test_domains = domains;
                }
                let shared_state = Arc::new(std::sync::Mutex::new(DnsSpeedTestState::default()));
                let cancel = Arc::new(AtomicBool::new(false));
                run_dns_speed_test(
                    dns_settings,
                    shared_state.clone(),
                    cancel,
                    snap.config.custom_global_config,
                )
                .await;

                let state = shared_state.lock().map(|g| g.clone()).unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&state)?);
                } else {
                    println!(
                        "{:<26} {:<10} {:<10} {:>6} {:>6} {:>6} {:>6} OK",
                        "SERVER", "PROTO", "ROLE", "MIN", "MED", "AVG", "MAX"
                    );
                    for rep in &state.reports {
                        println!(
                            "{:<26.26} {:<10} {:<10} {:>5}  {:>5}  {:>5}  {:>5}  {}/{}",
                            rep.server,
                            rep.protocol.label_en(),
                            rep.role,
                            rep.min_ms,
                            rep.median_ms,
                            rep.avg_ms,
                            rep.max_ms,
                            rep.success_count,
                            rep.total_count
                        );
                    }
                }
                Ok::<(), anyhow::Error>(())
            })
        }
        CliCommand::DnsFlush => {
            flush_dns_caches();
            let _ = try_send_control_command(
                &resolve_app_data_dir(),
                "flush_dns_cache",
                serde_json::json!({}),
            );
            println!("Локальный кэш DNS очищен.");
            Ok(())
        }
        CliCommand::Doctor { json, config_dir } => {
            let dir = config_dir.unwrap_or_else(resolve_app_data_dir);
            if let Ok(resp) =
                try_send_control_command(&dir, "export_diagnostics", serde_json::json!({}))
                && resp.get("ok").and_then(|v| v.as_bool()) == Some(true)
            {
                if json {
                    if let Some(rep) = resp.get("report") {
                        println!("{}", serde_json::to_string_pretty(rep)?);
                    } else {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    }
                    return Ok(());
                } else if let Some(txt) = resp.get("text").and_then(|v| v.as_str()) {
                    println!("{txt}");
                    return Ok(());
                }
            }

            let tokio_rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            tokio_rt.block_on(async move {
                let rt = DesyncRuntime::new_with_data_dir(dir);
                let report = rt.build_diagnostic_report().await;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    let is_en = rt
                        .snapshot()
                        .await
                        .config
                        .language
                        .eq_ignore_ascii_case("en");
                    println!("{}", report.format_text(is_en));
                }
                Ok::<(), anyhow::Error>(())
            })
        }
        CliCommand::Control {
            action,
            payload,
            json,
            config_dir,
            offline_fallback,
        } => {
            let dir = config_dir.unwrap_or_else(resolve_app_data_dir);
            let resp = match send_control_with_fallback(&dir, &action, &payload) {
                Ok(r) => r,
                Err(ipc_err) => {
                    if offline_fallback {
                        run_offline_control_action(&dir, &action, &payload)?
                    } else {
                        anyhow::bail!("Не удалось связаться с процессом Tachyon Desync: {ipc_err}");
                    }
                }
            };
            print_control_response(&action, &payload, &resp, json)
        }
        CliCommand::CheckpointExport { path, config_dir } => {
            let dir = config_dir.unwrap_or_else(resolve_app_data_dir);
            let resp =
                match try_send_control_command(&dir, "export_checkpoint", serde_json::json!({})) {
                    Ok(r) if r.get("ok").and_then(|v| v.as_bool()) == Some(true) => r,
                    _ => run_offline_control_action(
                        &dir,
                        "export_checkpoint",
                        &serde_json::json!({}),
                    )?,
                };
            let cp = resp
                .get("checkpoint")
                .ok_or_else(|| anyhow::anyhow!("Не удалось сформировать чекпоинт адаптивки"))?;
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let pretty = serde_json::to_string_pretty(cp)?;
            std::fs::write(&path, pretty)?;
            let count = cp.get("entry_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let rev = cp.get("revision").and_then(|v| v.as_u64()).unwrap_or(0);
            println!(
                "Чекпоинт адаптивки экспортирован в {} (записей: {count}, ревизия: {rev}).",
                path.display()
            );
            Ok(())
        }
        CliCommand::CheckpointImport {
            path,
            only_if_empty,
            json,
            config_dir,
        } => {
            let raw = std::fs::read_to_string(&path)?;
            let dir = config_dir.unwrap_or_else(resolve_app_data_dir);
            let payload = serde_json::json!({
                "raw": raw,
                "only_if_empty": only_if_empty,
            });
            let resp = match try_send_control_command(&dir, "import_checkpoint", payload.clone()) {
                Ok(r) => r,
                Err(_) => run_offline_control_action(&dir, "import_checkpoint", &payload)?,
            };
            if let Some(err) = resp.get("error").and_then(|v| v.as_str()) {
                if json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                    std::process::exit(1);
                }
                anyhow::bail!("Ошибка импорта чекпоинта: {err}");
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let Some(rep) = resp.get("report") {
                let applied = rep
                    .get("applied")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let domains = rep.get("domains").and_then(|v| v.as_u64()).unwrap_or(0);
                let subnets = rep.get("subnets").and_then(|v| v.as_u64()).unwrap_or(0);
                let rev = rep.get("revision").and_then(|v| v.as_u64()).unwrap_or(0);
                println!(
                    "Чекпоинт обработан (applied={applied}, доменов={domains}, подсетей={subnets}, ревизия={rev})."
                );
            }
            Ok(())
        }
        CliCommand::CheckpointStatus { json, config_dir } => {
            let dir = config_dir.unwrap_or_else(resolve_app_data_dir);
            let resp =
                match try_send_control_command(&dir, "checkpoint_status", serde_json::json!({})) {
                    Ok(r) => r,
                    Err(_) => run_offline_control_action(
                        &dir,
                        "checkpoint_status",
                        &serde_json::json!({}),
                    )?,
                };
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let Some(st) = resp.get("status") {
                let schema = st
                    .get("schema_version")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1);
                let rev = st.get("revision").and_then(|v| v.as_u64()).unwrap_or(0);
                let state = st
                    .pointer("/last_restore/state")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                println!("Схема чекпоинта: v{schema}");
                println!("Ревизия памяти:  {rev}");
                println!("Автовосстановление: {state}");
            }
            Ok(())
        }
        CliCommand::ConfigExport { path, config_dir } => {
            let dir = config_dir.unwrap_or_else(resolve_app_data_dir);
            let state_path = dir.join("state.json");
            let cfg: AppStateConfig = if state_path.exists() {
                let raw = std::fs::read_to_string(&state_path)?;
                serde_json::from_str(&raw)?
            } else {
                AppStateConfig::default()
            };
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let pretty = serde_json::to_string_pretty(&cfg)?;
            std::fs::write(&path, pretty)?;
            println!("Конфигурация экспортирована в {}", path.display());
            Ok(())
        }
        CliCommand::ConfigImport { path, config_dir } => {
            let raw = std::fs::read_to_string(&path)?;
            let cfg: AppStateConfig = serde_json::from_str(&raw)
                .map_err(|e| anyhow::anyhow!("Ошибка валидации конфигурации JSON: {e}"))?;
            let dir = config_dir.unwrap_or_else(resolve_app_data_dir);
            std::fs::create_dir_all(&dir)?;
            let state_path = dir.join("state.json");
            let pretty = serde_json::to_string_pretty(&cfg)?;
            std::fs::write(&state_path, pretty)?;
            println!(
                "Конфигурация проверена и импортирована в {}",
                state_path.display()
            );
            Ok(())
        }
        CliCommand::Gui { .. } => unreachable!(),
    }
}

fn print_ttl_report(tr: &crate::desync::AutoTtlReport) {
    println!("\nАвто-TTL: {} ({})", tr.optimal_ttl, tr.summary);
    for p in &tr.probes {
        println!(
            "  TTL={:<2} {:<10} {} ms ({})",
            p.ttl,
            if p.ok { "OK" } else { p.status.as_str() },
            p.rtt_ms,
            p.status
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gui_and_cli_only_defaults() {
        assert_eq!(
            parse_cli_args(&[]),
            Ok(CliCommand::Gui {
                start_minimized: false,
                autostart: true,
            })
        );
        assert_eq!(parse_cli_args_for_mode(&[], true), Ok(CliCommand::Help));
        assert_eq!(
            parse_cli_args(&["--minimized", "--no-autostart"]),
            Ok(CliCommand::Gui {
                start_minimized: true,
                autostart: false,
            })
        );
        assert_eq!(parse_cli_args(&["--help"]), Ok(CliCommand::Help));
        assert_eq!(
            parse_cli_args(&["--version", "--json"]),
            Ok(CliCommand::Version { json: true })
        );
        assert_eq!(
            parse_cli_args(&["recipes", "--json"]),
            Ok(CliCommand::Recipes { json: true })
        );
        assert_eq!(
            parse_cli_args(&["--check-upstream"]),
            Ok(CliCommand::Recipes { json: false })
        );
    }

    #[test]
    fn parses_run_and_checkpoint_flags() {
        assert_eq!(
            parse_cli_args(&[
                "run",
                "--mode",
                "local-proxy",
                "--port=10808",
                "--config",
                "C:\\tmp\\td",
                "--checkpoint",
                "C:\\tmp\\cp.json",
                "--checkpoint-if-empty",
                "--no-autostart",
                "--quiet",
            ]),
            Ok(CliCommand::Run {
                mode: Some(CaptureMode::LocalProxy),
                port: Some(10808),
                allow_lan: false,
                parent_pid: None,
                config_dir: Some(PathBuf::from("C:\\tmp\\td")),
                checkpoint: Some(PathBuf::from("C:\\tmp\\cp.json")),
                checkpoint_if_empty: true,
                no_autostart: true,
                quiet: true,
            })
        );
        assert_eq!(
            parse_cli_args(&["--headless", "--mode=tun", "--port", "7899"]),
            Ok(CliCommand::Run {
                mode: Some(CaptureMode::Tun),
                port: Some(7899),
                allow_lan: false,
                parent_pid: None,
                config_dir: None,
                checkpoint: None,
                checkpoint_if_empty: false,
                no_autostart: false,
                quiet: false,
            })
        );
    }

    #[test]
    fn parses_advanced_probe_diagnose_ttl_and_brain_commands() {
        assert_eq!(
            parse_cli_args(&[
                "probe",
                "youtube.com:8443",
                "--ip",
                "142.250.74.14",
                "--192k",
                "--verify-bytes",
                "65536",
                "--pq-hello",
                "--recipe=41",
                "--ttl",
                "--json",
            ]),
            Ok(CliCommand::Probe {
                domain: "youtube.com".to_string(),
                ip: Some("142.250.74.14".parse().unwrap()),
                port: 8443,
                stream_192k: true,
                verify_bytes: Some(65536),
                pq_hello: true,
                tls12: false,
                quic: false,
                sweep: false,
                scan_all: false,
                max_recipes: 12,
                path: None,
                method: None,
                timeout_ms: 2500,
                ttl: true,
                recipe: Some(41),
                json: true,
            })
        );
        assert!(parse_cli_args(&["probe", "youtube.com", "--recipe", "42"]).is_err());

        assert_eq!(
            parse_cli_args(&["diagnose", "discord.com", "--timeout-ms=5000", "--json"]),
            Ok(CliCommand::Diagnose {
                domain: "discord.com".to_string(),
                ip: None,
                port: 443,
                timeout_ms: 5000,
                json: true,
            })
        );
        assert_eq!(
            parse_cli_args(&["ttl", "youtube.com", "--binary", "-f", "json"]),
            Ok(CliCommand::Ttl {
                domain: "youtube.com".to_string(),
                ip: None,
                port: 443,
                binary: true,
                timeout_ms: 2200,
                json: true,
            })
        );
        assert_eq!(
            parse_cli_args(&["unpin", "youtube.com"]),
            Ok(CliCommand::Control {
                action: "unpin_domain".to_string(),
                payload: serde_json::json!({ "host": "youtube.com" }),
                json: false,
                config_dir: None,
                offline_fallback: true,
            })
        );
        assert_eq!(
            parse_cli_args(&["unban", "youtube.com", "--json"]),
            Ok(CliCommand::Control {
                action: "unban_domain".to_string(),
                payload: serde_json::json!({ "host": "youtube.com" }),
                json: true,
                config_dir: None,
                offline_fallback: true,
            })
        );
        assert_eq!(
            parse_cli_args(&["relearn", "discord.com"]),
            Ok(CliCommand::Control {
                action: "remove_learned_domain".to_string(),
                payload: serde_json::json!({ "host": "discord.com" }),
                json: false,
                config_dir: None,
                offline_fallback: true,
            })
        );
        assert_eq!(
            parse_cli_args(&["quic-reset", "youtube.com"]),
            Ok(CliCommand::Control {
                action: "reset_quic".to_string(),
                payload: serde_json::json!({ "host": "youtube.com" }),
                json: false,
                config_dir: None,
                offline_fallback: true,
            })
        );
        assert_eq!(
            parse_cli_args(&["checkpoint", "import", "cp.json", "--if-empty", "--json"]),
            Ok(CliCommand::CheckpointImport {
                path: PathBuf::from("cp.json"),
                only_if_empty: true,
                json: true,
                config_dir: None,
            })
        );
    }

    #[test]
    fn parses_dns_control_and_config_commands() {
        assert_eq!(
            parse_cli_args(&["dns", "bench", "--apply", "--json"]),
            Ok(CliCommand::DnsBench {
                apply: true,
                json: true,
            })
        );
        assert_eq!(
            parse_cli_args(&["dns", "speed", "youtube.com", "discord.com"]),
            Ok(CliCommand::DnsSpeed {
                domains: vec!["youtube.com".to_string(), "discord.com".to_string()],
                json: false,
            })
        );
        assert_eq!(parse_cli_args(&["dns", "flush"]), Ok(CliCommand::DnsFlush));
        assert_eq!(
            parse_cli_args(&["stop", "--exit"]),
            Ok(CliCommand::Control {
                action: "stop_process".to_string(),
                payload: serde_json::json!({}),
                json: false,
                config_dir: None,
                offline_fallback: false,
            })
        );
        assert_eq!(
            parse_cli_args(&["pin", "youtube.com", "37", "--json"]),
            Ok(CliCommand::Control {
                action: "pin_domain".to_string(),
                payload: serde_json::json!({ "host": "youtube.com", "recipe_id": 37 }),
                json: true,
                config_dir: None,
                offline_fallback: true,
            })
        );
        assert_eq!(
            parse_cli_args(&["config", "export", "backup.json"]),
            Ok(CliCommand::ConfigExport {
                path: PathBuf::from("backup.json"),
                config_dir: None,
            })
        );
        assert!(parse_cli_args(&["unknown-cmd"]).is_err());
    }
}
