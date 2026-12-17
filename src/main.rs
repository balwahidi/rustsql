#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;

use rustsql::{
    DEFAULT_MAX_CONNECTIONS, LoopbackServer, QueryOutput, ServerConfig, Session, SessionConfig,
    split_statements,
};

enum CliCommand {
    Help,
    Script {
        continue_on_error: bool,
        config: SessionConfig,
        data_dir: Option<PathBuf>,
    },
    Serve(ServerConfig),
}

fn print_root_help() {
    println!(
        "Usage:\n  \
           rustsql [OPTIONS] < script.sql\n  \
           rustsql serve --port <PORT> --user <USER> --database <DB> [--data-dir <PATH>] [--max-connections <N>] [--tls-cert <PATH> --tls-key <PATH>] [--max-execution-time-ms <MS>]\n\n\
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
           --max-execution-time-ms <MS>  Default per-query execution timeout in milliseconds"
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
    Ok(CliCommand::Serve(config))
}

fn parse_args() -> Result<CliCommand, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("serve") {
        return parse_serve_args(&args[1..]);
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
