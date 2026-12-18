#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;

use rustsql::{
    AccountStore, Catalog, DEFAULT_MAX_CONNECTIONS, LoopbackServer, QueryOutput, ServerConfig,
    Session, SessionConfig, backup_data_dir, check_import_sql, doctor_report_with_backup,
    export_logical_sql_from_dir, import_logical_sql, integrity_check, preview_alter_data_dir,
    restore_backup, split_statements, status_report, verify_backup,
};

enum CliCommand {
    Help,
    Script {
        continue_on_error: bool,
        config: SessionConfig,
        data_dir: Option<PathBuf>,
    },
    Serve(ServerConfig),
    Backup {
        data_dir: PathBuf,
        backup_dir: PathBuf,
    },
    Restore {
        backup_dir: PathBuf,
        target_dir: PathBuf,
    },
    Verify {
        backup_dir: PathBuf,
    },
    Dump {
        data_dir: PathBuf,
        output_file: Option<PathBuf>,
    },
    Import {
        data_dir: PathBuf,
        input_file: Option<PathBuf>,
        check_only: bool,
    },
    Check {
        data_dir: PathBuf,
    },
    Status {
        data_dir: PathBuf,
    },
    Doctor {
        data_dir: PathBuf,
        backup_dir: Option<PathBuf>,
    },
    MigratePreview {
        data_dir: PathBuf,
        sql: String,
    },
    AuthUpgrade {
        data_dir: PathBuf,
        clear_conflicting_grants: bool,
    },
}

fn print_root_help() {
    println!(
        "Usage:\n  \
           rustsql [OPTIONS] < script.sql\n  \
           rustsql serve --port <PORT> --user <USER> --database <DB> [--data-dir <PATH>] [--max-connections <N>] [--tls-cert <PATH> --tls-key <PATH>] [--max-execution-time-ms <MS>]\n  \
           rustsql backup --data-dir <DIR> --output <BACKUP_DIR>\n  \
           rustsql restore --backup-dir <BACKUP_DIR> --target-dir <TARGET_DIR>\n  \
           rustsql verify --backup-dir <BACKUP_DIR>\n  \
           rustsql dump --data-dir <DIR> [--output <FILE>]\n  \
           rustsql import --data-dir <DIR> [--input <FILE>] [--check-only]\n  \
           rustsql check --data-dir <DIR>\n  \
           rustsql status --data-dir <DIR>\n  \
           rustsql doctor --data-dir <DIR> [--backup-dir <BACKUP_DIR>]\n  \
           rustsql migrate-preview --data-dir <DIR> --sql \"<ALTER SQL>\"\n  \
           rustsql auth-upgrade --data-dir <DIR> [--clear-conflicting-grants]\n\n\
         Script Options:\n  \
           --data-dir <PATH>        Persist tables and catalog in <PATH> across runs\n  \
           --continue-on-error      Continue executing statements after errors\n  \
           --found-rows             Report matched rows instead of changed rows on UPDATE\n  \
           --no-backslash-escapes   Treat backslash literally inside string literals\n  \
           -h, --help               Show this help message\n\n\
         Serve Options (reads password ONLY from RUSTSQL_PASSWORD env var):\n  \
           --port <PORT>            Loopback TCP port on 127.0.0.1 (0 for ephemeral)\n  \
           --user <USER>            Authenticated username\n  \
           --database <DB>          Database name\n  \
           --data-dir <PATH>        Persist tables, catalog, and accounts in <PATH> across restarts\n  \
           --max-connections <N>    Maximum concurrent connections (default: {DEFAULT_MAX_CONNECTIONS})\n  \
           --tls-cert <PATH>        PEM certificate chain file to enable TLS (requires --tls-key)\n  \
           --tls-key <PATH>         PEM private key file to enable TLS (requires --tls-cert)\n  \
           --max-execution-time-ms <MS>  Default per-query execution timeout in milliseconds\n  \
           --metrics-port <PORT>    Loopback HTTP endpoint for /metrics, /healthz, /readyz (omitted = disabled)\n  \
           --slow-query-log <PATH>  JSONL slow-query log file (rotates at 64 MiB)\n  \
           --long-query-time-ms <MS>   Slow-query threshold in milliseconds (default: 1000)"
    );
}

fn parse_serve_args(args: &[String]) -> Result<CliCommand, String> {
    let mut port: Option<u16> = None;
    let mut user: Option<String> = None;
    let mut database: Option<String> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut max_connections: usize = DEFAULT_MAX_CONNECTIONS;
    let mut max_packet_bytes: Option<usize> = None;
    // Stage 7:
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut max_execution_time_ms: Option<u64> = None;
    // Block O:
    let mut metrics_port: Option<u16> = None;
    let mut slow_query_log: Option<PathBuf> = None;
    let mut long_query_time_ms: Option<u64> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_root_help();
                return Ok(CliCommand::Help);
            }
            "--password" | "-p" => {
                return Err(
                    "Password must be supplied via the RUSTSQL_PASSWORD environment variable, not command-line arguments"
                        .to_owned(),
                );
            }
            "--port" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --port".to_owned())?;
                let parsed = raw
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid --port value: '{raw}'"))?;
                port = Some(parsed);
            }
            "--user" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --user".to_owned())?;
                user = Some(raw.clone());
            }
            "--database" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --database".to_owned())?;
                database = Some(raw.clone());
            }
            "--data-dir" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --data-dir".to_owned())?;
                if raw.is_empty() {
                    return Err("--data-dir must not be empty".to_owned());
                }
                data_dir = Some(PathBuf::from(raw));
            }
            other if other.starts_with("--data-dir=") => {
                let raw = &other["--data-dir=".len()..];
                if raw.is_empty() {
                    return Err("--data-dir must not be empty".to_owned());
                }
                data_dir = Some(PathBuf::from(raw));
            }
            "--max-connections" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --max-connections".to_owned())?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid --max-connections value: '{raw}'"))?;
                if parsed == 0 {
                    return Err("--max-connections must be at least 1".to_owned());
                }
                max_connections = parsed;
            }
            "--max-packet-bytes" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --max-packet-bytes".to_owned())?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid --max-packet-bytes value: '{raw}'"))?;
                if parsed < 64 {
                    return Err("--max-packet-bytes must be at least 64".to_owned());
                }
                max_packet_bytes = Some(parsed);
            }
            // Stage 7: TLS and max_execution_time_ms flags.
            "--tls-cert" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --tls-cert".to_owned())?;
                if raw.is_empty() {
                    return Err("--tls-cert must not be empty".to_owned());
                }
                tls_cert = Some(PathBuf::from(raw));
            }
            other if other.starts_with("--tls-cert=") => {
                let raw = &other["--tls-cert=".len()..];
                if raw.is_empty() {
                    return Err("--tls-cert must not be empty".to_owned());
                }
                tls_cert = Some(PathBuf::from(raw));
            }
            "--tls-key" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --tls-key".to_owned())?;
                if raw.is_empty() {
                    return Err("--tls-key must not be empty".to_owned());
                }
                tls_key = Some(PathBuf::from(raw));
            }
            other if other.starts_with("--tls-key=") => {
                let raw = &other["--tls-key=".len()..];
                if raw.is_empty() {
                    return Err("--tls-key must not be empty".to_owned());
                }
                tls_key = Some(PathBuf::from(raw));
            }
            "--max-execution-time-ms" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --max-execution-time-ms".to_owned())?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --max-execution-time-ms value: '{raw}'"))?;
                max_execution_time_ms = (parsed > 0).then_some(parsed);
            }
            other if other.starts_with("--max-execution-time-ms=") => {
                let raw = &other["--max-execution-time-ms=".len()..];
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --max-execution-time-ms value: '{raw}'"))?;
                max_execution_time_ms = (parsed > 0).then_some(parsed);
            }
            // Block O: observability flags.
            "--metrics-port" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --metrics-port".to_owned())?;
                let parsed = raw
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid --metrics-port value: '{raw}'"))?;
                metrics_port = Some(parsed);
            }
            other if other.starts_with("--metrics-port=") => {
                let raw = &other["--metrics-port=".len()..];
                let parsed = raw
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid --metrics-port value: '{raw}'"))?;
                metrics_port = Some(parsed);
            }
            "--slow-query-log" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --slow-query-log".to_owned())?;
                if raw.is_empty() {
                    return Err("--slow-query-log must not be empty".to_owned());
                }
                slow_query_log = Some(PathBuf::from(raw));
            }
            other if other.starts_with("--slow-query-log=") => {
                let raw = &other["--slow-query-log=".len()..];
                if raw.is_empty() {
                    return Err("--slow-query-log must not be empty".to_owned());
                }
                slow_query_log = Some(PathBuf::from(raw));
            }
            "--long-query-time-ms" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --long-query-time-ms".to_owned())?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --long-query-time-ms value: '{raw}'"))?;
                long_query_time_ms = Some(parsed);
            }
            other if other.starts_with("--long-query-time-ms=") => {
                let raw = &other["--long-query-time-ms=".len()..];
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --long-query-time-ms value: '{raw}'"))?;
                long_query_time_ms = Some(parsed);
            }
            other if other.starts_with("--password=") || other.starts_with("-p=") => {
                return Err(
                    "Password must be supplied via the RUSTSQL_PASSWORD environment variable, not command-line arguments"
                        .to_owned(),
                );
            }
            other => return Err(format!("Unknown serve option: {other}")),
        }
        i += 1;
    }

    let port = port.ok_or_else(|| "Missing required option --port <PORT>".to_owned())?;
    let user = user.ok_or_else(|| "Missing required option --user <USER>".to_owned())?;
    let database = database.ok_or_else(|| "Missing required option --database <DB>".to_owned())?;

    let password = env::var("RUSTSQL_PASSWORD").map_err(|_| {
        "RUSTSQL_PASSWORD environment variable is not set (no default password is permitted)"
            .to_owned()
    })?;
    if password.is_empty() {
        return Err(
            "RUSTSQL_PASSWORD environment variable must not be empty (no default password is permitted)"
                .to_owned(),
        );
    }

    let mut config =
        ServerConfig::new(port, user, password, database).with_max_connections(max_connections);
    if let Some(max_pkt) = max_packet_bytes {
        config = config.with_max_packet_bytes(max_pkt);
    }
    if let Some(dir) = data_dir {
        config = config.with_data_dir(dir);
    }
    // Stage 7:
    match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            config = config.with_tls_files(cert, key);
        }
        (None, None) => {}
        _ => {
            return Err("Both --tls-cert and --tls-key must be supplied together".to_owned());
        }
    }
    if max_execution_time_ms.is_some() {
        config = config.with_max_execution_time_ms(max_execution_time_ms);
    }
    // Block O:
    if let Some(mport) = metrics_port {
        config = config.with_metrics_port(mport);
    }
    if let Some(path) = slow_query_log {
        config = config.with_slow_query_log(path);
    }
    if let Some(ms) = long_query_time_ms {
        config = config.with_long_query_time_ms(ms);
    }
    Ok(CliCommand::Serve(config))
}

fn take_flag_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    if let Some(rest) = args[*idx]
        .strip_prefix(flag)
        .and_then(|s| s.strip_prefix('='))
    {
        if rest.is_empty() {
            return Err(format!("{flag} must not be empty"));
        }
        return Ok(rest);
    }
    *idx += 1;
    let raw = args
        .get(*idx)
        .ok_or_else(|| format!("Missing value for {flag}"))?;
    if raw.is_empty() {
        return Err(format!("{flag} must not be empty"));
    }
    Ok(raw.as_str())
}

fn flag_matches(arg: &str, flag: &str) -> bool {
    arg == flag || arg.starts_with(&format!("{flag}="))
}

fn parse_backup_args(args: &[String]) -> Result<CliCommand, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut backup_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else if flag_matches(arg, "--output") {
            backup_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--output")?));
        } else if flag_matches(arg, "--backup-dir") {
            backup_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--backup-dir",
            )?));
        } else if flag_matches(arg, "--to") {
            backup_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--to")?));
        } else {
            return Err(format!("Unknown backup option: {arg}"));
        }
        i += 1;
    }
    let data_dir = data_dir.ok_or_else(|| "Missing required option --data-dir <DIR>".to_owned())?;
    let backup_dir =
        backup_dir.ok_or_else(|| "Missing required option --output <BACKUP_DIR>".to_owned())?;
    Ok(CliCommand::Backup {
        data_dir,
        backup_dir,
    })
}

fn parse_restore_args(args: &[String]) -> Result<CliCommand, String> {
    let mut backup_dir: Option<PathBuf> = None;
    let mut target_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if flag_matches(arg, "--backup-dir") {
            backup_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--backup-dir",
            )?));
        } else if flag_matches(arg, "--from") {
            backup_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--from")?));
        } else if flag_matches(arg, "--target-dir") {
            target_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--target-dir",
            )?));
        } else if flag_matches(arg, "--to") {
            target_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--to")?));
        } else if flag_matches(arg, "--data-dir") {
            target_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else {
            return Err(format!("Unknown restore option: {arg}"));
        }
        i += 1;
    }
    let backup_dir =
        backup_dir.ok_or_else(|| "Missing required option --backup-dir <BACKUP_DIR>".to_owned())?;
    let target_dir =
        target_dir.ok_or_else(|| "Missing required option --target-dir <TARGET_DIR>".to_owned())?;
    Ok(CliCommand::Restore {
        backup_dir,
        target_dir,
    })
}

fn parse_verify_args(args: &[String]) -> Result<CliCommand, String> {
    let mut backup_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if flag_matches(arg, "--backup-dir") {
            backup_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--backup-dir",
            )?));
        } else if flag_matches(arg, "--from") {
            backup_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--from")?));
        } else if !arg.starts_with('-') && backup_dir.is_none() {
            backup_dir = Some(PathBuf::from(arg));
        } else {
            return Err(format!("Unknown verify option: {arg}"));
        }
        i += 1;
    }
    let backup_dir =
        backup_dir.ok_or_else(|| "Missing required option --backup-dir <BACKUP_DIR>".to_owned())?;
    Ok(CliCommand::Verify { backup_dir })
}

fn parse_dump_args(args: &[String]) -> Result<CliCommand, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut output_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else if flag_matches(arg, "--output") {
            output_file = Some(PathBuf::from(take_flag_value(args, &mut i, "--output")?));
        } else {
            return Err(format!("Unknown dump option: {arg}"));
        }
        i += 1;
    }
    let data_dir = data_dir.ok_or_else(|| "Missing required option --data-dir <DIR>".to_owned())?;
    Ok(CliCommand::Dump {
        data_dir,
        output_file,
    })
}

fn parse_import_args(args: &[String]) -> Result<CliCommand, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut input_file: Option<PathBuf> = None;
    let mut check_only = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if arg == "--check-only" {
            check_only = true;
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else if flag_matches(arg, "--input") {
            input_file = Some(PathBuf::from(take_flag_value(args, &mut i, "--input")?));
        } else {
            return Err(format!("Unknown import option: {arg}"));
        }
        i += 1;
    }
    let data_dir = match data_dir {
        Some(d) => d,
        None if check_only => PathBuf::new(),
        None => return Err("Missing required option --data-dir <DIR>".to_owned()),
    };
    Ok(CliCommand::Import {
        data_dir,
        input_file,
        check_only,
    })
}

fn parse_single_data_dir_args(args: &[String], cmd_name: &str) -> Result<Option<PathBuf>, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(None);
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else {
            return Err(format!("Unknown {cmd_name} option: {arg}"));
        }
        i += 1;
    }
    let data_dir = data_dir.ok_or_else(|| "Missing required option --data-dir <DIR>".to_owned())?;
    Ok(Some(data_dir))
}

fn parse_doctor_args(args: &[String]) -> Result<CliCommand, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut backup_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else if flag_matches(arg, "--backup-dir") {
            backup_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--backup-dir",
            )?));
        } else {
            return Err(format!("Unknown doctor option: {arg}"));
        }
        i += 1;
    }
    let data_dir = data_dir.ok_or_else(|| "Missing required option --data-dir <DIR>".to_owned())?;
    Ok(CliCommand::Doctor {
        data_dir,
        backup_dir,
    })
}

fn parse_migrate_preview_args(args: &[String]) -> Result<CliCommand, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut sql: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else if flag_matches(arg, "--sql") {
            sql = Some(take_flag_value(args, &mut i, "--sql")?.to_owned());
        } else {
            return Err(format!("Unknown migrate-preview option: {arg}"));
        }
        i += 1;
    }
    let data_dir = data_dir.ok_or_else(|| "Missing required option --data-dir <DIR>".to_owned())?;
    let sql = sql.ok_or_else(|| "Missing required option --sql \"<ALTER SQL>\"".to_owned())?;
    Ok(CliCommand::MigratePreview { data_dir, sql })
}

fn parse_auth_upgrade_args(args: &[String]) -> Result<CliCommand, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut clear_conflicting_grants = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if arg == "--clear-conflicting-grants" {
            clear_conflicting_grants = true;
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else {
            return Err(format!("Unknown auth-upgrade option: {arg}"));
        }
        i += 1;
    }
    let data_dir = data_dir.ok_or_else(|| "Missing required option --data-dir <DIR>".to_owned())?;
    Ok(CliCommand::AuthUpgrade {
        data_dir,
        clear_conflicting_grants,
    })
}

fn parse_args() -> Result<CliCommand, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => return parse_serve_args(&args[1..]),
        Some("backup") => return parse_backup_args(&args[1..]),
        Some("restore") => return parse_restore_args(&args[1..]),
        Some("verify") => return parse_verify_args(&args[1..]),
        Some("dump") => return parse_dump_args(&args[1..]),
        Some("import") => return parse_import_args(&args[1..]),
        Some("check") => {
            return Ok(match parse_single_data_dir_args(&args[1..], "check")? {
                Some(data_dir) => CliCommand::Check { data_dir },
                None => CliCommand::Help,
            });
        }
        Some("status") => {
            return Ok(match parse_single_data_dir_args(&args[1..], "status")? {
                Some(data_dir) => CliCommand::Status { data_dir },
                None => CliCommand::Help,
            });
        }
        Some("doctor") => return parse_doctor_args(&args[1..]),
        Some("migrate-preview") => return parse_migrate_preview_args(&args[1..]),
        Some("auth-upgrade") => return parse_auth_upgrade_args(&args[1..]),
        _ => {}
    }

    let mut continue_on_error = false;
    let mut config = SessionConfig::default();
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--continue-on-error" => continue_on_error = true,
            "--found-rows" => config.found_rows = true,
            "--no-backslash-escapes" => config.no_backslash_escapes = true,
            "--data-dir" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --data-dir".to_owned())?;
                if raw.is_empty() {
                    return Err("--data-dir must not be empty".to_owned());
                }
                data_dir = Some(PathBuf::from(raw));
            }
            other if other.starts_with("--data-dir=") => {
                let raw = &other["--data-dir=".len()..];
                if raw.is_empty() {
                    return Err("--data-dir must not be empty".to_owned());
                }
                data_dir = Some(PathBuf::from(raw));
            }
            "-h" | "--help" => {
                print_root_help();
                return Ok(CliCommand::Help);
            }
            other => return Err(format!("Unknown option: {other}")),
        }
        i += 1;
    }

    Ok(CliCommand::Script {
        continue_on_error,
        config,
        data_dir,
    })
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn write_output(out: &mut impl Write, result: &QueryOutput) -> io::Result<()> {
    match result {
        QueryOutput::Rows { columns, rows } => {
            for (idx, col) in columns.iter().enumerate() {
                if idx > 0 {
                    out.write_all(b"\t")?;
                }
                out.write_all(col.name.as_bytes())?;
            }
            out.write_all(b"\n")?;

            for row in rows {
                for (idx, val) in row.iter().enumerate() {
                    if idx > 0 {
                        out.write_all(b"\t")?;
                    }
                    write!(out, "{val}")?;
                }
                out.write_all(b"\n")?;
            }
            writeln!(out, "{} row(s) in set", rows.len())?;
        }
        QueryOutput::Exec {
            matched_rows,
            changed_rows,
            affected_rows,
        } => {
            writeln!(
                out,
                "Query OK, {affected_rows} row(s) affected (matched: {matched_rows}, changed: {changed_rows})"
            )?;
        }
    }
    Ok(())
}

fn run_serve(config: ServerConfig) -> ExitCode {
    let server = match LoopbackServer::bind(config) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to start loopback server: {err}");
            return ExitCode::from(2);
        }
    };

    let ready_line = format!(
        "{{\"ready\":true,\"host\":\"127.0.0.1\",\"port\":{},\"database\":\"{}\",\"tls\":{}}}",
        server.port(),
        json_escape(server.database()),
        server.tls_enabled()
    );
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if writeln!(handle, "{ready_line}").is_err() || handle.flush().is_err() {
        return ExitCode::from(2);
    }
    if let Some(maddr) = server.metrics_addr() {
        let _ = writeln!(
            handle,
            "Metrics HTTP: http://{maddr}/metrics (healthz, readyz)"
        );
        let _ = handle.flush();
    }
    drop(handle);

    loop {
        thread::park();
    }
}

fn main() -> ExitCode {
    let cmd = match parse_args() {
        Ok(cmd) => cmd,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    match cmd {
        CliCommand::Help => ExitCode::SUCCESS,
        CliCommand::Serve(config) => run_serve(config),
        CliCommand::Backup {
            data_dir,
            backup_dir,
        } => match backup_data_dir(&data_dir, &backup_dir) {
            Ok(manifest) => {
                println!("backup_dir: {}", backup_dir.display());
                println!("format_version: {}", manifest.format_version);
                println!("files: {}", manifest.file_sha256.len());
                println!("tables: {}", manifest.table_digests.len());
                println!("total_rows: {}", manifest.total_rows);
                println!("verified: {}", manifest.verified);
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::Restore {
            backup_dir,
            target_dir,
        } => match restore_backup(&backup_dir, &target_dir) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::Verify { backup_dir } => match verify_backup(&backup_dir) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::Dump {
            data_dir,
            output_file,
        } => match export_logical_sql_from_dir(&data_dir) {
            Ok(sql) => {
                if let Some(path) = output_file {
                    if let Err(err) = fs::write(&path, sql.as_bytes()) {
                        eprintln!(
                            "error: failed to write dump file '{}': {err}",
                            path.display()
                        );
                        return ExitCode::FAILURE;
                    }
                } else {
                    print!("{sql}");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::Import {
            data_dir,
            input_file,
            check_only,
        } => {
            let sql = match input_file {
                Some(path) => match fs::read_to_string(&path) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("error: failed to read '{}': {err}", path.display());
                        return ExitCode::FAILURE;
                    }
                },
                None => {
                    let mut buf = String::new();
                    if let Err(err) = io::stdin().read_to_string(&mut buf) {
                        eprintln!("error: failed to read stdin: {err}");
                        return ExitCode::from(2);
                    }
                    buf
                }
            };
            if check_only {
                let precheck = check_import_sql(&sql);
                print!("{precheck}");
                return if precheck.ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                };
            }
            let mut session = match Session::open(&data_dir) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::FAILURE;
                }
            };
            match import_logical_sql(&mut session, &sql) {
                Ok(report) => {
                    print!("{report}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::Check { data_dir } => match integrity_check(&data_dir) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::Status { data_dir } => match status_report(&data_dir) {
            Ok(report) => {
                print!("{report}");
                if report.healthy {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::Doctor {
            data_dir,
            backup_dir,
        } => match doctor_report_with_backup(&data_dir, backup_dir.as_deref()) {
            Ok(report) => {
                print!("{report}");
                if report.healthy {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::MigratePreview { data_dir, sql } => {
            match preview_alter_data_dir(&data_dir, &sql) {
                Ok(preview) => {
                    print!("{preview}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::AuthUpgrade {
            data_dir,
            clear_conflicting_grants,
        } => {
            let auth_path = data_dir.join("rustsql.auth");
            if !auth_path.exists() {
                println!(
                    "No rustsql.auth file found in '{}'; nothing to upgrade.",
                    data_dir.display()
                );
                return ExitCode::SUCCESS;
            }
            let db_path = data_dir.join("rustsql.db");
            if !db_path.exists() {
                eprintln!(
                    "error: data directory '{}' does not contain an initialized 'rustsql.db'",
                    data_dir.display()
                );
                return ExitCode::FAILURE;
            }
            // Acquire the exclusive FilePageStore directory lock (`rustsql.lock`) and hold it
            // across the entire read + atomic rewrite of `rustsql.auth` so a live server cannot
            // race with or overwrite the upgraded auth file.
            let catalog = match Catalog::open(&data_dir) {
                Ok(cat) => cat,
                Err(err) if err.message.contains("already locked") => {
                    eprintln!(
                        "error: data directory '{}' is locked by a running RustSQL server; stop the running server before running 'rustsql auth-upgrade'",
                        data_dir.display()
                    );
                    return ExitCode::FAILURE;
                }
                Err(err) => {
                    eprintln!(
                        "error: failed to open data directory '{}': {err}",
                        data_dir.display()
                    );
                    return ExitCode::FAILURE;
                }
            };
            let store = match AccountStore::open_existing(&auth_path) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to read '{}': {err}", auth_path.display());
                    return ExitCode::FAILURE;
                }
            };
            let exit_code = if clear_conflicting_grants {
                match store.clear_conflicting_legacy_table_grants(&catalog) {
                    Ok(cleared) => {
                        if cleared.is_empty() {
                            println!(
                                "No conflicting legacy V1 table grants found; rustsql.auth is on format version {}.",
                                store.format_version()
                            );
                        } else {
                            println!(
                                "Cleared {} conflicting legacy V1 table grant(s) and upgraded rustsql.auth to format version {}:",
                                cleared.len(),
                                store.format_version()
                            );
                            for conflict in &cleared {
                                println!("  - {conflict}");
                            }
                            println!(
                                "Reapply the intended exact-case GRANT statements after starting the server."
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("error: failed to upgrade '{}': {err}", auth_path.display());
                        ExitCode::FAILURE
                    }
                }
            } else {
                match store.validate_or_upgrade_legacy_table_grants(&catalog) {
                    Ok(()) => {
                        println!(
                            "rustsql.auth is compatible with exact-case table grants (format version {}).",
                            store.format_version()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("{err}");
                        ExitCode::FAILURE
                    }
                }
            };
            drop(catalog);
            exit_code
        }
        CliCommand::Script {
            continue_on_error,
            config,
            data_dir,
        } => {
            let mut script = String::new();
            if let Err(err) = io::stdin().read_to_string(&mut script) {
                eprintln!("error: failed to read stdin: {err}");
                return ExitCode::from(2);
            }

            let statements = split_statements(&script, config.no_backslash_escapes);
            let mut session = match data_dir {
                Some(dir) => match Session::open_with_config(config, dir) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("{err}");
                        return ExitCode::from(2);
                    }
                },
                None => Session::with_config(config),
            };
            let stdout = io::stdout();
            let mut out = io::BufWriter::new(stdout.lock());
            let mut had_error = false;

            for sql in statements {
                match session.execute_one(sql) {
                    Ok(result) => {
                        if let Err(err) = write_output(&mut out, &result) {
                            eprintln!("error: failed to write stdout: {err}");
                            return ExitCode::from(2);
                        }
                    }
                    Err(err) => {
                        had_error = true;
                        let _ = out.flush();
                        eprintln!("{err}");
                        if !continue_on_error {
                            let _ = session.flush();
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }

            if let Err(err) = session.flush() {
                eprintln!("{err}");
                return ExitCode::from(2);
            }

            if let Err(err) = out.flush() {
                eprintln!("error: failed to flush stdout: {err}");
                return ExitCode::from(2);
            }

            if had_error {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}
