#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use rustsql::{QueryOutput, Session, SessionConfig, split_statements};

struct CliOptions {
    continue_on_error: bool,
    config: SessionConfig,
}

fn parse_args() -> Result<Option<CliOptions>, String> {
    let mut continue_on_error = false;
    let mut config = SessionConfig::default();

    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--continue-on-error" => continue_on_error = true,
            "--found-rows" => config.found_rows = true,
            "--no-backslash-escapes" => config.no_backslash_escapes = true,
            "-h" | "--help" => {
                println!(
                    "Usage: rustsql [OPTIONS] < script.sql\n\n\
                     Options:\n\
                       --continue-on-error      Continue executing statements after errors\n\
                       --found-rows             Report matched rows instead of changed rows on UPDATE\n\
                       --no-backslash-escapes   Treat backslash literally inside string literals\n\
                       -h, --help               Show this help message"
                );
                return Ok(None);
            }
            other => return Err(format!("Unknown option: {other}")),
        }
    }

    Ok(Some(CliOptions {
        continue_on_error,
        config,
    }))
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

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(Some(opts)) => opts,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut script = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut script) {
        eprintln!("error: failed to read stdin: {err}");
        return ExitCode::from(2);
    }

    let statements = split_statements(&script, opts.config.no_backslash_escapes);
    let mut session = Session::with_config(opts.config);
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
                if !opts.continue_on_error {
                    return ExitCode::FAILURE;
                }
            }
        }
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
