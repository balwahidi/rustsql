#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;

use rustsql::ast::Statement;
use rustsql::ast::TableOp;
use rustsql::memory::MemoryLimits;
use rustsql::server::CONNECTION_THREAD_STACK_BYTES;
use rustsql::storage::pager::{DB_FILE_NAME, DEFAULT_MAX_CACHED_PAGES};
use rustsql::{
    AccountStore, Catalog, DEFAULT_MAX_CONNECTIONS, LogLevel, LoopbackServer, PitrRestoreOptions,
    PitrTarget, QueryOutput, ServerConfig, Session, SessionConfig, SqlError,
    backup_data_dir_with_report, check_import_sql, disable_wal_archiving,
    doctor_report_with_backup, export_logical_sql_with_warnings, import_logical_sql,
    integrity_check, open_locked_readonly_catalog, parse_pitr_timestamp_utc, parse_statement,
    preview_alter_data_dir, promote_replica_offline, prune_wal_archive_dir, restore_backup,
    restore_backup_pitr, seed_replica_from_backup, split_statements, sql_text_from_bytes,
    status_report, take_next_statement, verify_backup, verify_wal_archive_dir,
    verify_wal_archive_for, write_private_file,
};

mod signals;
use signals::StopSignals;

enum CliCommand {
    Help,
    Script {
        continue_on_error: bool,
        config: Box<SessionConfig>,
        data_dir: Option<PathBuf>,
    },
    Serve(Box<ServerConfig>),
    Backup {
        data_dir: PathBuf,
        backup_dir: PathBuf,
        wal_archive_dir: Option<PathBuf>,
    },
    Restore {
        backup_dir: PathBuf,
        target_dir: PathBuf,
        pitr: Option<(PathBuf, PitrRestoreOptions)>,
    },
    Archive {
        archive_dir: PathBuf,
        retain_from_lsn: Option<u64>,
        /// The data directory or backup that the archive is checked against.
        database_dir: Option<PathBuf>,
    },
    ArchiveDisable {
        data_dir: PathBuf,
        force: bool,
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
    ReplicaInit {
        backup_dir: PathBuf,
        target_dir: PathBuf,
    },
    ReplicaPromote {
        data_dir: PathBuf,
    },
}

fn print_root_help() {
    println!(
        "Usage:\n  \
           rustsql [OPTIONS] < script.sql\n  \
           rustsql serve --port <PORT> --user <USER> --database <DB> [--bind-address <IP>] [--allow-insecure-non-loopback] [--data-dir <PATH>] [--wal-archive-dir <DIR>] [--backup-dir <DIR>] [--local-infile] [--new-accounts] [--secure-file-priv <DIR>] [--max-connections <N>] [--max-packet-bytes <N>] [--max-undo-bytes <N>] [--max-transaction-bytes <N>] [--tls-cert <PATH> --tls-key <PATH> [--tls-ca <PATH> [--tls-require-client-cert]]] [--max-execution-time-ms <MS>] [--metrics-port <PORT>] [--slow-query-log <PATH>] [--long-query-time-ms <MS>] [--log-level <off|error|warn|info>]\n  \
           rustsql backup --data-dir <DIR> --output <BACKUP_DIR> [--wal-archive-dir <DIR>]\n  \
           rustsql restore --backup-dir <BACKUP_DIR> --target-dir <TARGET_DIR> [--wal-archive <DIR> [--live-wal <PATH>] [--target-lsn <N> | --target-time <UTC> | --target-tx <N>] [--exclusive]]\n  \
           rustsql archive-verify --wal-archive <DIR> [--data-dir <DIR> | --backup-dir <DIR>]\n  \
           rustsql archive-prune --wal-archive <DIR> --retain-from-lsn <N>\n  \
           rustsql archive-disable --data-dir <DIR> [--force]\n  \
           rustsql verify --backup-dir <BACKUP_DIR>\n  \
           rustsql dump --data-dir <DIR> [--output <FILE>]\n  \
           rustsql import --data-dir <DIR> [--input <FILE>] [--check-only]\n  \
           rustsql check --data-dir <DIR>\n  \
           rustsql status --data-dir <DIR>\n  \
           rustsql doctor --data-dir <DIR> [--backup-dir <BACKUP_DIR>]\n  \
           rustsql migrate-preview --data-dir <DIR> --sql \"<ALTER SQL>\"\n  \
           rustsql auth-upgrade --data-dir <DIR> [--clear-conflicting-grants]\n  \
           rustsql replica-init --backup-dir <DIR> --target-dir <DIR>\n  \
           rustsql replica-promote --data-dir <DIR>\n\n\
         Script Options:\n  \
           --data-dir <PATH>        Persist tables and catalog in <PATH> across runs\n  \
           --continue-on-error      Continue executing statements after errors\n  \
           --found-rows             Report matched rows instead of changed rows on UPDATE\n  \
           --no-backslash-escapes   Treat backslash literally inside string literals\n  \
           -h, --help               Show this help message\n\n\
         Serve Options (reads password ONLY from RUSTSQL_PASSWORD env var):\n  \
           --port <PORT>            MySQL listener TCP port (0 for ephemeral)\n  \
           --bind-address <IP>      MySQL listener bind IP (default: 127.0.0.1)\n  \
           --allow-insecure-non-loopback  Allow plaintext listeners on non-loopback bind addresses\n  \
           --user <USER>            Authenticated username\n  \
           --database <DB>          Database name\n  \
           --data-dir <PATH>        Persist tables, catalog, and accounts in <PATH> across restarts\n  \
           --wal-archive-dir <DIR>  Archive WAL before checkpoint recycling (requires --data-dir)\n  \
           --backup-dir <DIR>       Confine SQL BACKUP DATABASE TO '<dir>' destinations under <DIR>\n  \
           --local-infile           Enable LOAD DATA LOCAL INFILE (default: disabled)\n  \
           --new-accounts           Start with <USER> as the only account if rustsql.auth was lost\n  \
           --secure-file-priv <DIR> Confine server-side LOAD DATA INFILE reads to existing <DIR>\n  \
           --max-connections <N>    Maximum concurrent connections (default: {DEFAULT_MAX_CONNECTIONS})\n  \
           --max-packet-bytes <N>   max_allowed_packet, the largest statement or parameter (default: 67108864)\n  \
           --max-undo-bytes <N>     Row history kept for open snapshots, in memory (default: 536870912)\n  \
           --max-transaction-bytes <N>\n  \
                                    Pages one transaction may change, in bytes; half as much in\n  \
                                    buffered rows. All of it is kept in memory (default: 1073741824)\n  \
           --max-query-memory-bytes <N>\n  \
                                    Memory one query may hold; more fails with error 1038\n  \
                                    (default: a quarter of the machine's memory)\n  \
           --max-total-query-memory-bytes <N>\n  \
                                    The same for all queries together (default: half of it)\n  \
           --max-query-temp-bytes <N>\n  \
                                    Temporary files of one query, for sorting and for results\n  \
                                    that wait for a slow client (default: 4294967296)\n  \
           --tls-cert <PATH>        PEM certificate chain file to enable TLS (requires --tls-key)\n  \
           --tls-key <PATH>         PEM private key file to enable TLS (requires --tls-cert)\n  \
           --tls-ca <PATH>          PEM CA bundle verifying client certificates (requires --tls-cert/--tls-key)\n  \
           --tls-require-client-cert  Require CA-verified client cert on all TLS connections (requires --tls-ca)\n  \
           --max-execution-time-ms <MS>  Default per-query execution timeout in milliseconds\n  \
           --metrics-port <PORT>    Loopback HTTP endpoint for /metrics, /healthz, /readyz (omitted = disabled)\n  \
           --slow-query-log <PATH>  JSONL slow-query log file (rotates at 64 MiB)\n  \
           --long-query-time-ms <MS>   Slow-query threshold in milliseconds (default: 1000)\n  \
           --log-level <LEVEL>         Events logged on stderr: off, error, warn or info (default: info)\n  \
           --replication-port <PORT>   Replication listener port (0 for ephemeral)\n  \
           --replication-bind-address <IP>  Replication listener bind IP (default: 127.0.0.1)\n  \
           --max-replicas <N>          Max concurrent replicas (default: 16)\n  \
           --wal-keep-bytes <BYTES>    Completed WAL kept on disk in <data-dir>/rustsql.replwal for replicas (default with replication: twice --max-transaction-bytes, 2 GiB)\n  \
           --replica-of <HOST:PORT>    Start as async standby replicating from primary (password via RUSTSQL_REPLICA_PASSWORD or RUSTSQL_PASSWORD)\n  \
           --replica-user <USER>       Replication user for --replica-of (defaults to --user)\n  \
           --replica-tls-ca <PATH>     PEM CA certificate for TLS verification to --replica-of\n  \
           --replica-tls-cert <PATH>   PEM client certificate for standby mTLS (requires --replica-tls-key, --replica-tls-ca)\n  \
           --replica-tls-key <PATH>    PEM client private key for standby mTLS (requires --replica-tls-cert, --replica-tls-ca)"
    );
}

/// Maximum allowed `--long-query-time-ms` value (365 days in ms, matching SQL `SET long_query_time`).
const MAX_LONG_QUERY_TIME_MS: u64 = 31_536_000_000;

fn parse_serve_args(args: &[String]) -> Result<CliCommand, String> {
    let mut port: Option<u16> = None;
    let mut user: Option<String> = None;
    let mut database: Option<String> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut wal_archive_dir = None;
    let mut backup_dir: Option<PathBuf> = None;
    let mut local_infile = false;
    let mut new_accounts = false;
    let mut secure_file_priv: Option<PathBuf> = None;
    let mut log_level = LogLevel::Info;
    let mut max_connections: usize = DEFAULT_MAX_CONNECTIONS;
    let mut max_packet_bytes: Option<usize> = None;
    let mut max_undo_bytes: Option<usize> = None;
    let mut max_transaction_bytes: Option<usize> = None;
    let mut max_query_memory: Option<u64> = None;
    let mut max_total_query_memory: Option<u64> = None;
    let mut max_query_temp: Option<u64> = None;
    // Stage 7:
    // Block N2: networking & mTLS flags.
    let mut bind_address: Option<std::net::IpAddr> = None;
    let mut replication_bind_address: Option<std::net::IpAddr> = None;
    let mut allow_insecure_non_loopback = false;
    // Stage 7 + Block N2:
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_ca: Option<PathBuf> = None;
    let mut tls_require_client_cert = false;
    let mut max_execution_time_ms: Option<u64> = None;
    // Block O:
    let mut metrics_port: Option<u16> = None;
    let mut slow_query_log: Option<PathBuf> = None;
    let mut long_query_time_ms: Option<u64> = None;
    // Block R3 + Block N2:
    let mut replication_port: Option<u16> = None;
    let mut max_replicas: Option<usize> = None;
    let mut wal_keep_bytes: Option<u64> = None;
    let mut replica_of: Option<String> = None;
    let mut replica_user: Option<String> = None;
    let mut replica_tls_ca: Option<PathBuf> = None;
    let mut replica_tls_cert: Option<PathBuf> = None;
    let mut replica_tls_key: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if flag_matches(arg, "--password") || flag_matches(arg, "-p") {
            return Err(
                "Password must be supplied via the RUSTSQL_PASSWORD environment variable, not command-line arguments"
                    .to_owned(),
            );
        } else if flag_matches(arg, "--replica-password") {
            return Err(
                "Replication password must be supplied via RUSTSQL_REPLICA_PASSWORD (or RUSTSQL_PASSWORD) environment variable, not command-line arguments"
                    .to_owned(),
            );
        } else if flag_matches(arg, "--port") {
            port = Some(parse_flag_num(args, &mut i, "--port")?);
        } else if flag_matches(arg, "--log-level") {
            let name = take_flag_value(args, &mut i, "--log-level")?;
            log_level = LogLevel::parse(name).ok_or_else(|| {
                format!("--log-level must be off, error, warn or info, not {name}")
            })?;
        } else if flag_matches(arg, "--bind-address") {
            let raw = take_flag_value(args, &mut i, "--bind-address")?;
            let ip: std::net::IpAddr = raw
                .parse()
                .map_err(|_| format!("Invalid --bind-address IP: '{raw}'"))?;
            bind_address = Some(ip);
        } else if flag_matches(arg, "--replication-bind-address") {
            let raw = take_flag_value(args, &mut i, "--replication-bind-address")?;
            let ip: std::net::IpAddr = raw
                .parse()
                .map_err(|_| format!("Invalid --replication-bind-address IP: '{raw}'"))?;
            replication_bind_address = Some(ip);
        } else if arg == "--allow-insecure-non-loopback" {
            allow_insecure_non_loopback = true;
        } else if flag_matches(arg, "--user") {
            user = Some(take_raw_flag_value(args, &mut i, "--user")?.to_owned());
        } else if flag_matches(arg, "--database") {
            database = Some(take_raw_flag_value(args, &mut i, "--database")?.to_owned());
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else if flag_matches(arg, "--wal-archive-dir") {
            wal_archive_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--wal-archive-dir",
            )?));
        } else if flag_matches(arg, "--wal-archive") {
            wal_archive_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--wal-archive",
            )?));
        } else if flag_matches(arg, "--backup-dir") {
            backup_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--backup-dir",
            )?));
        } else if arg == "--local-infile" {
            local_infile = true;
        } else if arg == "--new-accounts" {
            new_accounts = true;
        } else if flag_matches(arg, "--secure-file-priv") {
            secure_file_priv = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--secure-file-priv",
            )?));
        } else if flag_matches(arg, "--max-connections") {
            let parsed: usize = parse_flag_num(args, &mut i, "--max-connections")?;
            if parsed == 0 {
                return Err("--max-connections must be at least 1".to_owned());
            }
            max_connections = parsed;
        } else if flag_matches(arg, "--max-packet-bytes") {
            let parsed: usize = parse_flag_num(args, &mut i, "--max-packet-bytes")?;
            if parsed < 64 {
                return Err("--max-packet-bytes must be at least 64".to_owned());
            }
            max_packet_bytes = Some(parsed);
        } else if flag_matches(arg, "--max-undo-bytes") {
            max_undo_bytes = Some(parse_flag_num(args, &mut i, "--max-undo-bytes")?);
        } else if flag_matches(arg, "--max-transaction-bytes") {
            max_transaction_bytes = Some(parse_flag_num(args, &mut i, "--max-transaction-bytes")?);
        } else if flag_matches(arg, "--max-query-memory-bytes") {
            max_query_memory = Some(parse_flag_num(args, &mut i, "--max-query-memory-bytes")?);
        } else if flag_matches(arg, "--max-total-query-memory-bytes") {
            let flag = "--max-total-query-memory-bytes";
            max_total_query_memory = Some(parse_flag_num(args, &mut i, flag)?);
        } else if flag_matches(arg, "--max-query-temp-bytes") {
            max_query_temp = Some(parse_flag_num(args, &mut i, "--max-query-temp-bytes")?);
        } else if flag_matches(arg, "--tls-cert") {
            tls_cert = Some(PathBuf::from(take_flag_value(args, &mut i, "--tls-cert")?));
        } else if flag_matches(arg, "--tls-key") {
            tls_key = Some(PathBuf::from(take_flag_value(args, &mut i, "--tls-key")?));
        } else if flag_matches(arg, "--tls-ca") {
            tls_ca = Some(PathBuf::from(take_flag_value(args, &mut i, "--tls-ca")?));
        } else if arg == "--tls-require-client-cert" {
            tls_require_client_cert = true;
        } else if flag_matches(arg, "--max-execution-time-ms") {
            let parsed: u64 = parse_flag_num(args, &mut i, "--max-execution-time-ms")?;
            max_execution_time_ms = (parsed > 0).then_some(parsed);
        } else if flag_matches(arg, "--metrics-port") {
            metrics_port = Some(parse_flag_num(args, &mut i, "--metrics-port")?);
        } else if flag_matches(arg, "--slow-query-log") {
            slow_query_log = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--slow-query-log",
            )?));
        } else if flag_matches(arg, "--long-query-time-ms") {
            let parsed: u64 = parse_flag_num(args, &mut i, "--long-query-time-ms")?;
            if parsed > MAX_LONG_QUERY_TIME_MS {
                return Err(format!(
                    "--long-query-time-ms must be <= {MAX_LONG_QUERY_TIME_MS}"
                ));
            }
            long_query_time_ms = Some(parsed);
        } else if flag_matches(arg, "--replication-port") {
            replication_port = Some(parse_flag_num(args, &mut i, "--replication-port")?);
        } else if flag_matches(arg, "--max-replicas") {
            let parsed: usize = parse_flag_num(args, &mut i, "--max-replicas")?;
            if parsed == 0 {
                return Err("--max-replicas must be at least 1".to_owned());
            }
            max_replicas = Some(parsed);
        } else if flag_matches(arg, "--wal-keep-bytes") {
            wal_keep_bytes = Some(parse_flag_num(args, &mut i, "--wal-keep-bytes")?);
        } else if flag_matches(arg, "--replica-of") {
            replica_of = Some(take_flag_value(args, &mut i, "--replica-of")?.to_owned());
        } else if flag_matches(arg, "--replica-user") {
            replica_user = Some(take_raw_flag_value(args, &mut i, "--replica-user")?.to_owned());
        } else if flag_matches(arg, "--replica-tls-ca") {
            replica_tls_ca = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--replica-tls-ca",
            )?));
        } else if flag_matches(arg, "--replica-tls-cert") {
            replica_tls_cert = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--replica-tls-cert",
            )?));
        } else if flag_matches(arg, "--replica-tls-key") {
            replica_tls_key = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--replica-tls-key",
            )?));
        } else {
            return Err(format!("Unknown serve option: {arg}"));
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
    config = config.with_log_level(log_level);
    if let Some(max_pkt) = max_packet_bytes {
        config = config.with_max_packet_bytes(max_pkt);
    }
    if let Some(max_undo) = max_undo_bytes {
        config = config.with_max_undo_bytes(max_undo);
    }
    if let Some(max_tx) = max_transaction_bytes {
        config = config.with_max_transaction_bytes(max_tx);
    }
    config.memory_limits =
        MemoryLimits::of_machine().with(max_query_memory, max_total_query_memory)?;
    if let Some(bytes) = max_query_temp {
        config.max_spill_bytes = bytes;
    }
    if let Some(dir) = data_dir {
        config = config.with_data_dir(dir);
    }
    if let Some(dir) = wal_archive_dir {
        config = config.with_wal_archive_dir(dir);
    }
    if let Some(dir) = backup_dir {
        config = config.with_backup_dir(dir);
    }
    if local_infile {
        config = config.with_local_infile(true);
    }
    config = config.with_new_accounts(new_accounts);
    if let Some(dir) = secure_file_priv {
        config = config.with_secure_file_priv(dir);
    }
    // Block N2:
    if let Some(addr) = bind_address {
        config = config.with_bind_address(addr);
    }
    if let Some(addr) = replication_bind_address {
        config = config.with_replication_bind_address(addr);
    }
    if allow_insecure_non_loopback {
        config = config.with_allow_insecure_non_loopback(true);
    }
    // Stage 7 + Block N2:
    match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            config = config.with_tls_files(cert, key);
        }
        (None, None) => {}
        _ => {
            return Err("Both --tls-cert and --tls-key must be supplied together".to_owned());
        }
    }
    if let Some(ca) = tls_ca {
        if config.tls_cert.is_none() || config.tls_key.is_none() {
            return Err("--tls-ca requires --tls-cert and --tls-key".to_owned());
        }
        config = config.with_tls_ca(ca);
    }
    if tls_require_client_cert {
        if config.tls_ca.is_none() {
            return Err("--tls-require-client-cert requires --tls-ca".to_owned());
        }
        config = config.with_tls_require_client_cert(true);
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
    // Block R3:
    if let Some(rport) = replication_port {
        config = config.with_replication_port(rport);
    }
    if let Some(mr) = max_replicas {
        config = config.with_max_replicas(mr);
    }
    if let Some(keep) = wal_keep_bytes {
        config = config.with_wal_keep_bytes(keep);
    }
    if let Some(primary) = replica_of {
        if config.wal_archive_dir.is_some() {
            return Err(
                "--wal-archive-dir cannot be combined with --replica-of on a standby".to_owned(),
            );
        }
        let r_user = replica_user.unwrap_or_else(|| config.user.clone());
        let r_pw = match env::var("RUSTSQL_REPLICA_PASSWORD") {
            Ok(pw) => pw,
            Err(_) => env::var("RUSTSQL_PASSWORD").unwrap_or_default(),
        };
        if r_pw.is_empty() {
            return Err(
                "RUSTSQL_REPLICA_PASSWORD (or RUSTSQL_PASSWORD) must be non-empty when --replica-of is set"
                    .to_owned(),
            );
        }
        config = config.with_replica_of(primary, r_user, r_pw);
        if let Some(ca) = replica_tls_ca {
            config = config.with_replica_tls_ca(ca);
        }
        match (replica_tls_cert, replica_tls_key) {
            (Some(cert), Some(key)) => {
                if config.replica_tls_ca.is_none() {
                    return Err(
                        "--replica-tls-cert and --replica-tls-key require --replica-tls-ca"
                            .to_owned(),
                    );
                }
                config = config.with_replica_tls_client_cert(cert, key);
            }
            (None, None) => {}
            _ => {
                return Err(
                    "Both --replica-tls-cert and --replica-tls-key must be supplied together"
                        .to_owned(),
                );
            }
        }
    } else if replica_user.is_some()
        || replica_tls_ca.is_some()
        || replica_tls_cert.is_some()
        || replica_tls_key.is_some()
    {
        return Err(
            "--replica-user, --replica-tls-ca, --replica-tls-cert, and --replica-tls-key require --replica-of"
                .to_owned(),
        );
    }
    Ok(CliCommand::Serve(Box::new(config)))
}

fn take_raw_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, String> {
    if let Some(rest) = args[*idx]
        .strip_prefix(flag)
        .and_then(|s| s.strip_prefix('='))
    {
        return Ok(rest);
    }
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value for {flag}"))
}

fn take_flag_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    let raw = take_raw_flag_value(args, idx, flag)?;
    if raw.is_empty() {
        return Err(format!("{flag} must not be empty"));
    }
    Ok(raw)
}

fn parse_flag_num<T: std::str::FromStr>(
    args: &[String],
    idx: &mut usize,
    flag: &str,
) -> Result<T, String> {
    let raw = take_raw_flag_value(args, idx, flag)?;
    raw.parse::<T>()
        .map_err(|_| format!("Invalid {flag} value: '{raw}'"))
}

fn flag_matches(arg: &str, flag: &str) -> bool {
    arg == flag
        || arg
            .strip_prefix(flag)
            .is_some_and(|rest| rest.starts_with('='))
}

fn parse_backup_args(args: &[String]) -> Result<CliCommand, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut backup_dir: Option<PathBuf> = None;
    let mut wal_archive_dir: Option<PathBuf> = None;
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
        } else if flag_matches(arg, "--wal-archive-dir") {
            wal_archive_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--wal-archive-dir",
            )?));
        } else if flag_matches(arg, "--wal-archive") {
            wal_archive_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--wal-archive",
            )?));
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
        wal_archive_dir,
    })
}

fn parse_restore_args(args: &[String]) -> Result<CliCommand, String> {
    let mut backup_dir: Option<PathBuf> = None;
    let mut target_dir: Option<PathBuf> = None;
    let mut archive_dir = None;
    let mut live_wal_path = None;
    let mut target = PitrTarget::Latest;
    let mut exclusive = false;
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
        } else if flag_matches(arg, "--wal-archive") {
            archive_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--wal-archive",
            )?));
        } else if flag_matches(arg, "--wal-archive-dir") {
            archive_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--wal-archive-dir",
            )?));
        } else if flag_matches(arg, "--live-wal") {
            live_wal_path = Some(PathBuf::from(take_flag_value(args, &mut i, "--live-wal")?));
        } else if arg == "--exclusive" {
            exclusive = true;
        } else if flag_matches(arg, "--target-lsn") {
            if target != PitrTarget::Latest {
                return Err(
                    "--target-lsn, --target-time and --target-tx are mutually exclusive".to_owned(),
                );
            }
            target = PitrTarget::TargetLsn {
                lsn: parse_flag_num::<u64>(args, &mut i, "--target-lsn")?,
                inclusive: true,
            };
        } else if flag_matches(arg, "--target-tx") {
            if target != PitrTarget::Latest {
                return Err(
                    "--target-lsn, --target-time and --target-tx are mutually exclusive".to_owned(),
                );
            }
            let tx_id: u64 = parse_flag_num(args, &mut i, "--target-tx")?;
            if tx_id == 0 {
                return Err("--target-tx must be at least 1".to_owned());
            }
            target = PitrTarget::TargetTxId {
                tx_id,
                inclusive: true,
            };
        } else if flag_matches(arg, "--target-time") {
            if target != PitrTarget::Latest {
                return Err(
                    "--target-lsn, --target-time and --target-tx are mutually exclusive".to_owned(),
                );
            }
            target = PitrTarget::TargetTimeUs {
                ts_us: parse_pitr_timestamp_utc(take_flag_value(args, &mut i, "--target-time")?)
                    .map_err(|err| err.to_string())?,
                inclusive: true,
            };
        } else {
            return Err(format!("Unknown restore option: {arg}"));
        }
        i += 1;
    }
    let backup_dir =
        backup_dir.ok_or_else(|| "Missing required option --backup-dir <BACKUP_DIR>".to_owned())?;
    let target_dir =
        target_dir.ok_or_else(|| "Missing required option --target-dir <TARGET_DIR>".to_owned())?;
    let require_target_reached = target != PitrTarget::Latest;
    if archive_dir.is_none() && (live_wal_path.is_some() || require_target_reached || exclusive) {
        return Err("PITR restore options require --wal-archive <DIR>".to_owned());
    }
    match &mut target {
        PitrTarget::Latest if exclusive => {
            return Err("--exclusive requires a recovery target".to_owned());
        }
        PitrTarget::Latest => {}
        PitrTarget::TargetLsn { inclusive, .. }
        | PitrTarget::TargetTimeUs { inclusive, .. }
        | PitrTarget::TargetTxId { inclusive, .. } => *inclusive = !exclusive,
    }
    Ok(CliCommand::Restore {
        backup_dir,
        target_dir,
        pitr: archive_dir.map(|dir| {
            (
                dir,
                PitrRestoreOptions {
                    target,
                    live_wal_path,
                    require_target_reached,
                },
            )
        }),
    })
}

fn parse_archive_args(args: &[String], prune: bool) -> Result<CliCommand, String> {
    let mut archive_dir = None;
    let mut database_dir = None;
    let mut retain_from_lsn = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if flag_matches(arg, "--wal-archive") {
            archive_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--wal-archive",
            )?));
        } else if flag_matches(arg, "--wal-archive-dir") {
            archive_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--wal-archive-dir",
            )?));
        } else if !prune && flag_matches(arg, "--data-dir") {
            database_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else if !prune && flag_matches(arg, "--backup-dir") {
            database_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--backup-dir",
            )?));
        } else if prune && flag_matches(arg, "--retain-from-lsn") {
            let lsn: u64 = parse_flag_num(args, &mut i, "--retain-from-lsn")?;
            if lsn == 0 {
                return Err("--retain-from-lsn must be at least 1".to_owned());
            }
            retain_from_lsn = Some(lsn);
        } else {
            return Err(format!("Unknown archive option: {arg}"));
        }
        i += 1;
    }
    if prune && retain_from_lsn.is_none() {
        return Err("Missing required option --retain-from-lsn <N>".to_owned());
    }
    Ok(CliCommand::Archive {
        archive_dir: archive_dir
            .ok_or_else(|| "Missing required option --wal-archive <DIR>".to_owned())?,
        retain_from_lsn,
        database_dir,
    })
}

fn parse_archive_disable_args(args: &[String]) -> Result<CliCommand, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else if arg == "--force" {
            force = true;
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--data-dir")?));
        } else {
            return Err(format!("Unknown archive-disable option: {arg}"));
        }
        i += 1;
    }
    let data_dir = data_dir.ok_or_else(|| "Missing required option --data-dir <DIR>".to_owned())?;
    Ok(CliCommand::ArchiveDisable { data_dir, force })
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

fn parse_replica_init_args(args: &[String]) -> Result<CliCommand, String> {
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
        } else if flag_matches(arg, "--target-dir") {
            target_dir = Some(PathBuf::from(take_flag_value(
                args,
                &mut i,
                "--target-dir",
            )?));
        } else {
            return Err(format!("Unknown replica-init option: {arg}"));
        }
        i += 1;
    }
    let backup_dir =
        backup_dir.ok_or_else(|| "Missing required option --backup-dir <DIR>".to_owned())?;
    let target_dir =
        target_dir.ok_or_else(|| "Missing required option --target-dir <DIR>".to_owned())?;
    Ok(CliCommand::ReplicaInit {
        backup_dir,
        target_dir,
    })
}

fn parse_args() -> Result<CliCommand, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => return parse_serve_args(&args[1..]),
        Some("backup") => return parse_backup_args(&args[1..]),
        Some("restore") => return parse_restore_args(&args[1..]),
        Some("archive-verify") => return parse_archive_args(&args[1..], false),
        Some("archive-prune") => return parse_archive_args(&args[1..], true),
        Some("archive-disable") => return parse_archive_disable_args(&args[1..]),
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
        Some("replica-init") => return parse_replica_init_args(&args[1..]),
        Some("replica-promote") => {
            return Ok(
                match parse_single_data_dir_args(&args[1..], "replica-promote")? {
                    Some(data_dir) => CliCommand::ReplicaPromote { data_dir },
                    None => CliCommand::Help,
                },
            );
        }
        _ => {}
    }

    let mut continue_on_error = false;
    let mut config = SessionConfig::default();
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--continue-on-error" {
            continue_on_error = true;
        } else if arg == "--found-rows" {
            config.found_rows = true;
        } else if arg == "--no-backslash-escapes" {
            config.no_backslash_escapes = true;
        } else if flag_matches(arg, "--data-dir") {
            data_dir = Some(PathBuf::from(take_flag_value(&args, &mut i, "--data-dir")?));
        } else if matches!(arg, "-h" | "--help") {
            print_root_help();
            return Ok(CliCommand::Help);
        } else {
            return Err(format!("Unknown option: {arg}"));
        }
        i += 1;
    }

    Ok(CliCommand::Script {
        continue_on_error,
        config: Box::new(config),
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
    let mut server = match LoopbackServer::bind(config) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to start loopback server: {err}");
            return ExitCode::from(2);
        }
    };

    let signals = match StopSignals::listen() {
        Ok(signals) => signals,
        Err(err) => {
            eprintln!("error: cannot listen for signals: {err}");
            return ExitCode::from(2);
        }
    };

    let mut ready_line = format!(
        "{{\"ready\":true,\"host\":\"{}\",\"port\":{},\"database\":\"{}\",\"tls\":{}",
        server.local_addr().ip(),
        server.port(),
        json_escape(server.database()),
        server.tls_enabled()
    );
    if let Some(maddr) = server.metrics_addr() {
        use std::fmt::Write as _;
        let _ = write!(ready_line, ",\"metrics_port\":{}", maddr.port());
    }
    if let Some(rport) = server.replication_port() {
        use std::fmt::Write as _;
        let _ = write!(ready_line, ",\"replication_port\":{rport}");
    }
    ready_line.push('}');
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if writeln!(handle, "{ready_line}").is_err() || handle.flush().is_err() {
        return ExitCode::from(2);
    }
    drop(handle);
    if let Some(maddr) = server.metrics_addr() {
        eprintln!("Metrics HTTP: http://{maddr}/metrics (healthz, readyz)");
    }

    let requested_by =
        server.wait_for_shutdown_request_or(|| signals.received().map(str::to_owned));
    server.log(LogLevel::Info, &format!("shutting down: {requested_by}"));
    match server.shutdown_gracefully() {
        Ok(()) => {
            server.log(LogLevel::Info, "shutdown complete");
            ExitCode::SUCCESS
        }
        Err(err) => {
            server.log(
                LogLevel::Error,
                &format!("shutdown could not checkpoint: {err}"),
            );
            ExitCode::FAILURE
        }
    }
}

fn print_report(report: Result<impl std::fmt::Display, SqlError>) -> ExitCode {
    match report {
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

fn stmt_is_strictly_readonly(sql: &str, config: &SessionConfig) -> bool {
    let Ok(stmt) = parse_statement(sql, config) else {
        return false;
    };
    match stmt {
        Statement::Select(_)
        | Statement::Union(_)
        | Statement::Explain { .. }
        | Statement::ShowWarnings
        | Statement::ShowCreateTable(_)
        | Statement::ShowCreateView(_)
        | Statement::ShowCreateTrigger(_)
        | Statement::ShowTriggers { .. }
        | Statement::ShowCreateDatabase(_)
        | Statement::ShowCollation { .. }
        | Statement::ShowCharset { .. }
        | Statement::DescribeTable { .. }
        | Statement::ShowIndexes { .. }
        | Statement::ShowDatabases { .. }
        | Statement::ShowVariables { .. }
        | Statement::ShowStatus { .. }
        | Statement::ShowTableStatus { .. }
        | Statement::Use(_)
        | Statement::EmptyComment
        | Statement::ShowTables { .. }
        | Statement::ShowProcesslist { .. }
        | Statement::ShowExtra { .. }
        | Statement::ShowWhere { .. }
        | Statement::TableMaintenance {
            op: TableOp::Check | TableOp::Checksum,
            ..
        } => true,
        Statement::TableMaintenance { .. } => false,
        Statement::Account(stmt) => !stmt.changes_accounts(),
        Statement::Prepare { .. }
        | Statement::Execute { .. }
        | Statement::Deallocate { .. }
        | Statement::Do(_)
        | Statement::MissingRoutine { .. }
        | Statement::CreateDatabase { .. }
        | Statement::AlterDatabase { .. }
        | Statement::DropDatabase { .. }
        | Statement::CreateTable(_)
        | Statement::DropTable { .. }
        | Statement::TruncateTable { .. }
        | Statement::AlterTable(_)
        | Statement::RenameTables(_)
        | Statement::CreateView(_)
        | Statement::DropView { .. }
        | Statement::CreateTrigger(_)
        | Statement::DropTrigger { .. }
        | Statement::CreateIndex(_)
        | Statement::DropIndex(_)
        | Statement::Insert(_)
        | Statement::Update(_)
        | Statement::MultiUpdate(_)
        | Statement::Delete(_)
        | Statement::MultiDelete(_)
        | Statement::Set(_)
        | Statement::Begin
        | Statement::BeginConsistentSnapshot
        | Statement::StartTransaction { .. }
        | Statement::EndTransaction { .. }
        | Statement::Commit
        | Statement::Rollback
        | Statement::Savepoint(_)
        | Statement::RollbackToSavepoint(_)
        | Statement::ReleaseSavepoint(_)
        | Statement::LockTables(_)
        | Statement::UnlockTables
        | Statement::KillQuery { .. }
        | Statement::KillConnection { .. }
        | Statement::BackupDatabase { .. }
        | Statement::LoadData(_)
        | Statement::ResetPersist { .. }
        | Statement::AnalyzeTable { .. }
        | Statement::ShowReplicaStatus
        | Statement::ShowReplicas
        | Statement::StartReplica
        | Statement::StopReplica
        | Statement::PromoteReplica
        | Statement::Shutdown => false,
    }
}

fn script_is_strictly_readonly(statements: &[&str], config: &SessionConfig) -> bool {
    !statements.is_empty()
        && statements
            .iter()
            .all(|sql| stmt_is_strictly_readonly(sql, config))
}

fn main() -> ExitCode {
    // `import`, `dump` and recovery parse stored SQL as deeply as a connection does, which the
    // platform's main thread (1 MiB on Windows) cannot hold.
    let cli = thread::Builder::new()
        .name("rustsql-main".to_owned())
        .stack_size(CONNECTION_THREAD_STACK_BYTES)
        .spawn(run_cli);
    match cli {
        Ok(handle) => handle
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        Err(e) => {
            eprintln!("error: could not start the main thread: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli() -> ExitCode {
    let cmd = match parse_args() {
        Ok(cmd) => cmd,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    match cmd {
        CliCommand::Help => ExitCode::SUCCESS,
        CliCommand::Serve(config) => run_serve(*config),
        CliCommand::Backup {
            data_dir,
            backup_dir,
            wal_archive_dir,
        } => {
            match backup_data_dir_with_report(&data_dir, &backup_dir, wal_archive_dir.as_deref()) {
                Ok((manifest, broken_foreign_keys)) => {
                    println!("backup_dir: {}", backup_dir.display());
                    println!("format_version: {}", manifest.format_version);
                    println!("files: {}", manifest.file_sha256.len());
                    println!("tables: {}", manifest.table_digests.len());
                    println!("total_rows: {}", manifest.total_rows);
                    if let Some(backup_lsn) = manifest.backup_lsn {
                        println!("backup_lsn: {backup_lsn}");
                    }
                    if let Some(wal_generation) = manifest.wal_generation {
                        println!("wal_generation: {wal_generation}");
                    }
                    if let Some(ref timeline_id) = manifest.timeline_id {
                        println!("timeline_id: {timeline_id}");
                    }
                    println!("verified: {}", manifest.verified);
                    for key in &broken_foreign_keys {
                        println!("warning: {key}");
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::Restore {
            backup_dir,
            target_dir,
            pitr,
        } => match pitr {
            Some((archive_dir, opts)) => print_report(restore_backup_pitr(
                backup_dir,
                archive_dir,
                target_dir,
                &opts,
            )),
            None => print_report(restore_backup(backup_dir, target_dir)),
        },
        CliCommand::Archive {
            archive_dir,
            retain_from_lsn: Some(lsn),
            ..
        } => print_report(prune_wal_archive_dir(archive_dir, lsn).map(|report| {
            format!(
                "removed_generations: {:?}\nretained_segments: {}\nfreed_bytes: {}\n",
                report.removed_generations, report.retained_segments, report.freed_bytes
            )
        })),
        CliCommand::Archive {
            archive_dir,
            retain_from_lsn: None,
            database_dir,
        } => {
            let verified = match &database_dir {
                Some(database) => verify_wal_archive_for(archive_dir, database),
                None => verify_wal_archive_dir(archive_dir),
            };
            print_report(verified.and_then(|report| {
                if !report.verified {
                    return Err(SqlError::storage(format!(
                        "WAL archive failed continuity verification (missing generations: {:?}, errors: {:?})",
                        report.missing_generations, report.continuity_errors
                    )));
                }
                let database = database_dir.as_ref().map_or_else(
                    || "not checked (pass --data-dir or --backup-dir)".to_owned(),
                    |dir| format!("matches {}", dir.display()),
                );
                Ok(format!(
                    "segments: {}\ntotal_bytes: {}\ndatabase: {database}\nverified: true\n",
                    report.segments.len(),
                    report.total_bytes
                ))
            }))
        }
        CliCommand::ArchiveDisable { data_dir, force } => {
            print_report(disable_wal_archiving(&data_dir, force))
        }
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
        } => match export_logical_sql_with_warnings(&data_dir) {
            Ok((sql, warnings)) => {
                for warning in warnings {
                    eprintln!("warning: {warning}");
                }
                if let Some(path) = output_file {
                    if let Err(err) = write_private_file(&path, sql.as_bytes()) {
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
            let bytes = match input_file {
                Some(path) => match fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        eprintln!("error: failed to read '{}': {err}", path.display());
                        return ExitCode::FAILURE;
                    }
                },
                None => {
                    let mut buf = Vec::new();
                    if let Err(err) = io::stdin().read_to_end(&mut buf) {
                        eprintln!("error: failed to read stdin: {err}");
                        return ExitCode::from(2);
                    }
                    buf
                }
            };
            let sql = match sql_text_from_bytes(&bytes, false) {
                Ok(sql) => sql,
                Err(at) => {
                    let line = bytes[..at].iter().filter(|&&b| b == b'\n').count() + 1;
                    eprintln!("error: the input is not UTF-8 (line {line})");
                    return ExitCode::FAILURE;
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
            // A replica keeps its auth file too; it opens as a standby, without writing data.
            let standby_mode = rustsql::storage::standby::is_standby_dir(&data_dir);
            let catalog = match standby_mode.map_err(rustsql::SqlError::from).and_then(
                |standby_mode| {
                    Catalog::open_with_config(
                        &data_dir,
                        rustsql::storage::PersistentStoreConfig {
                            standby_mode,
                            ..Default::default()
                        },
                    )
                },
            ) {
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
        CliCommand::ReplicaInit {
            backup_dir,
            target_dir,
        } => match seed_replica_from_backup(&backup_dir, &target_dir) {
            Ok(report) => {
                println!(
                    "Replica initialized from '{}' into '{}' ({} files, {} tables, {} rows; timeline preserved).",
                    report.backup_dir.display(),
                    report.target_dir.display(),
                    report.files_verified,
                    report.tables_verified,
                    report.total_rows
                );
                for key in &report.broken_foreign_keys {
                    println!("warning: {key}");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: replica-init failed: {err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::ReplicaPromote { data_dir } => match promote_replica_offline(&data_dir) {
            Ok(report) => {
                println!(
                    "Promoted replica '{}': old_timeline={} new_timeline={} promoted_lsn={} new_wal_generation={}",
                    data_dir.display(),
                    report.old_timeline_id,
                    report.new_timeline_id,
                    report.promoted_lsn,
                    report.new_wal_generation
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: replica-promote failed: {err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::Script {
            continue_on_error,
            config,
            data_dir,
        } => {
            let config = *config;
            let mut script = String::new();
            if let Err(err) = io::stdin().read_to_string(&mut script) {
                eprintln!("error: failed to read stdin: {err}");
                return ExitCode::from(2);
            }

            // A script that changes the `sql_mode` is not read-only, so its start mode is enough here.
            let readonly_dir = data_dir
                .as_ref()
                .is_some_and(|dir| dir.join(DB_FILE_NAME).exists())
                && script_is_strictly_readonly(&split_statements(&script, &config), &config);
            let mut session = match data_dir {
                Some(dir) if readonly_dir => {
                    match open_locked_readonly_catalog(&dir, DEFAULT_MAX_CACHED_PAGES) {
                        Ok((catalog, _)) => Session::with_owned_catalog(config, catalog),
                        Err(err) => {
                            eprintln!("{err}");
                            return ExitCode::from(2);
                        }
                    }
                }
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
            let mut executed_any_write = false;

            let mut remaining = script.as_str();
            while let Some((sql, rest)) = take_next_statement(remaining, session.config()) {
                remaining = rest;
                if sql.is_empty() {
                    continue;
                }
                let is_write = !readonly_dir && !stmt_is_strictly_readonly(sql, session.config());
                match session.execute_one(sql) {
                    Ok(result) => {
                        if is_write {
                            executed_any_write = true;
                        }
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
                            if !readonly_dir && executed_any_write {
                                let _ = session.flush();
                            }
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }

            if !readonly_dir
                && executed_any_write
                && let Err(err) = session.flush()
            {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_owned()).collect()
    }

    #[test]
    fn serve_rejects_out_of_range_long_query_time_ms() {
        let err = parse_serve_args(&s(&[
            "--port=0",
            "--user=root",
            "--database=db",
            "--long-query-time-ms=31536000001",
        ]))
        .err()
        .expect("should reject > 31_536_000_000");
        assert!(err.contains("31536000000"), "unexpected error: {err}");

        let err2 = parse_serve_args(&s(&[
            "--port",
            "0",
            "--user",
            "root",
            "--database",
            "db",
            "--long-query-time-ms",
            "999999999999",
        ]))
        .err()
        .expect("should reject space-separated > max");
        assert!(err2.contains("31536000000"), "unexpected error: {err2}");
    }

    #[test]
    fn flag_helpers_handle_both_forms() {
        let args = s(&["--metrics-port=9100", "--long-query-time-ms", "250"]);
        let mut i = 0;
        assert!(flag_matches(&args[i], "--metrics-port"));
        assert!(!flag_matches(&args[i], "--metrics"));
        let port: u16 = parse_flag_num(&args, &mut i, "--metrics-port").unwrap();
        assert_eq!(port, 9100);
        assert_eq!(i, 0);

        i += 1;
        assert!(flag_matches(&args[i], "--long-query-time-ms"));
        let ms: u64 = parse_flag_num(&args, &mut i, "--long-query-time-ms").unwrap();
        assert_eq!(ms, 250);
        assert_eq!(i, 2);
    }

    #[test]
    fn cli_pitr_flags_and_aliases_parse_and_reject_zero_bounds() {
        // backup accepts --wal-archive-dir and --wal-archive alias
        let CliCommand::Backup {
            wal_archive_dir, ..
        } = parse_backup_args(&s(&[
            "--data-dir=/d",
            "--output=/b",
            "--wal-archive-dir=/a",
        ]))
        .expect("backup --wal-archive-dir")
        else {
            panic!("expected Backup");
        };
        assert_eq!(wal_archive_dir, Some(PathBuf::from("/a")));

        let CliCommand::Backup {
            wal_archive_dir, ..
        } = parse_backup_args(&s(&[
            "--data-dir",
            "/d",
            "--output",
            "/b",
            "--wal-archive",
            "/a2",
        ]))
        .expect("backup --wal-archive alias")
        else {
            panic!("expected Backup");
        };
        assert_eq!(wal_archive_dir, Some(PathBuf::from("/a2")));

        // restore accepts --wal-archive-dir alias and rejects --target-tx 0
        let CliCommand::Restore { pitr, .. } = parse_restore_args(&s(&[
            "--backup-dir=/b",
            "--target-dir=/t",
            "--wal-archive-dir=/a",
            "--target-tx=7",
        ]))
        .expect("restore with --wal-archive-dir") else {
            panic!("expected Restore");
        };
        let (arch, opts) = pitr.expect("pitr opts");
        assert_eq!(arch, PathBuf::from("/a"));
        assert_eq!(
            opts.target,
            PitrTarget::TargetTxId {
                tx_id: 7,
                inclusive: true,
            }
        );

        let tx_zero_err = parse_restore_args(&s(&[
            "--backup-dir=/b",
            "--target-dir=/t",
            "--wal-archive=/a",
            "--target-tx=0",
        ]))
        .err()
        .expect("must reject --target-tx 0");
        assert_eq!(tx_zero_err, "--target-tx must be at least 1");

        // serve accepts --wal-archive alias (tested via builder + flag recognition)
        let cfg = ServerConfig::new(0, "u", "p", "db").with_wal_archive_dir("/arch");
        assert_eq!(cfg.wal_archive_dir, Some(PathBuf::from("/arch")));
        if let Err(err) = parse_serve_args(&s(&[
            "--port=0",
            "--user=u",
            "--database=db",
            "--wal-archive=/arch",
        ])) {
            assert!(
                !err.contains("Unknown serve option"),
                "serve must accept --wal-archive alias, got: {err}"
            );
        }

        // archive-verify and archive-prune accept --wal-archive-dir alias and reject --retain-from-lsn 0
        let CliCommand::Archive {
            archive_dir,
            retain_from_lsn,
            database_dir,
        } = parse_archive_args(&s(&["--wal-archive-dir=/a"]), false)
            .expect("archive-verify --wal-archive-dir")
        else {
            panic!("expected Archive");
        };
        assert_eq!(archive_dir, PathBuf::from("/a"));
        assert_eq!(retain_from_lsn, None);
        assert_eq!(database_dir, None);

        let prune_zero_err = parse_archive_args(
            &s(&["--wal-archive-dir=/a", "--retain-from-lsn", "0"]),
            true,
        )
        .err()
        .expect("must reject --retain-from-lsn 0");
        assert_eq!(prune_zero_err, "--retain-from-lsn must be at least 1");

        // archive-disable parses --data-dir and optional --force
        let CliCommand::ArchiveDisable { data_dir, force } =
            parse_archive_disable_args(&s(&["--data-dir=/d", "--force"]))
                .expect("archive-disable --force")
        else {
            panic!("expected ArchiveDisable");
        };
        assert_eq!(data_dir, PathBuf::from("/d"));
        assert!(force);

        let CliCommand::ArchiveDisable { data_dir, force } =
            parse_archive_disable_args(&s(&["--data-dir", "/d2"]))
                .expect("archive-disable without --force")
        else {
            panic!("expected ArchiveDisable");
        };
        assert_eq!(data_dir, PathBuf::from("/d2"));
        assert!(!force);

        assert!(parse_archive_disable_args(&s(&["--force"])).is_err());
        assert!(parse_archive_disable_args(&s(&["--data-dir=/d", "--bogus"])).is_err());
    }

    #[test]
    fn script_readonly_detection_classifies_queries_and_writes() {
        let cfg = SessionConfig::default();
        assert!(script_is_strictly_readonly(&["SELECT 1"], &cfg));
        assert!(script_is_strictly_readonly(
            &[
                "USE app",
                "SHOW TABLES",
                "SELECT * FROM t",
                "EXPLAIN SELECT 1"
            ],
            &cfg
        ));
        assert!(script_is_strictly_readonly(
            &["DESCRIBE t", "SHOW CREATE TABLE t", "SHOW VARIABLES"],
            &cfg
        ));
        assert!(!script_is_strictly_readonly(&[], &cfg));
        assert!(!script_is_strictly_readonly(
            &["SELECT 1", "INSERT INTO t VALUES (1)"],
            &cfg
        ));
        assert!(!script_is_strictly_readonly(
            &["CREATE TABLE t (id INT PRIMARY KEY)"],
            &cfg
        ));
        assert!(!script_is_strictly_readonly(
            &["SET GLOBAL long_query_time = 1"],
            &cfg
        ));
        assert!(!script_is_strictly_readonly(&["BEGIN", "SELECT 1"], &cfg));
        assert!(!script_is_strictly_readonly(&["NOT VALID SQL"], &cfg));
    }
}
