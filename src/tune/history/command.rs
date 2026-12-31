use super::{date, open, path, read_events, read_run, SCHEMA};
use anyhow::{bail, Context, Result};
use clap::{Arg, ArgAction, Command};
use serde_json::{json, Value};
use std::io::Write;

pub(crate) fn command_for_help() -> Command {
    crate::help::configure(
        Command::new("syq tuning-cache")
            .about("Inspect and clear local transfer tuning history")
            .subcommand_required(true)
            .subcommand(
                Command::new("list")
                    .about("List recent transfers, newest first")
                    .arg(
                    Arg::new("limit")
                        .long("limit")
                        .value_name("N")
                        .help("Show at most N transfers")
                        .default_value("50")
                        .value_parser(clap::value_parser!(u32)),
                ),
            )
            .subcommand(
                Command::new("show")
                    .about("Show a transfer's measurements and decisions")
                    .arg(
                        Arg::new("id")
                            .required(true)
                            .value_name("ID")
                            .help("Transfer ID shown by tuning-cache list")
                            .value_parser(clap::value_parser!(i64)),
                    )
                    .arg(
                        Arg::new("html")
                            .long("html")
                            .action(ArgAction::SetTrue)
                            .help("Write a standalone interactive timeline to stdout"),
                    ),
            )
            .subcommand(
                Command::new("export")
                    .about("Export history as NDJSON; omit ID for every transfer")
                    .arg(
                        Arg::new("id")
                            .value_name("ID")
                            .help("Transfer ID shown by tuning-cache list; omit to export every transfer")
                            .value_parser(clap::value_parser!(i64)),
                    ),
            )
            .subcommand(
                Command::new("clear").about("Delete recorded history and what is remembered of servers, so later copies start afresh"),
            ),
    )
}

pub(crate) fn run(args: &[std::ffi::OsString]) -> Result<i32> {
    let matches = match command_for_help().try_get_matches_from(
        std::iter::once(std::ffi::OsString::from("syq tuning-cache")).chain(args.iter().cloned()),
    ) {
        Ok(matches) => matches,
        Err(error) => {
            let code = error.exit_code();
            error.print()?;
            return Ok(code);
        }
    };
    crate::fsops::reserve_startup_descriptors();
    if matches.subcommand_name() != Some("clear") {
        return run_with_history(&matches, path());
    }
    // Whatever becomes of one of them, the other one goes.
    let forgotten = crate::conn::forget_connections().context("clear the tuning memory");
    let code = match path() {
        // Only the history is turned off.
        None if crate::conn::remembers_connections() => 0,
        path => run_with_history(&matches, path)?,
    };
    forgotten.map(|()| code)
}

fn run_with_history(matches: &clap::ArgMatches, path: Option<std::path::PathBuf>) -> Result<i32> {
    let path = path.context("tuning persistence is disabled")?;
    if !path.exists() {
        if matches.subcommand_name() == Some("clear") || matches.subcommand_name() == Some("list") {
            return Ok(0);
        }
        bail!("no tuning history has been recorded");
    }
    let db = open(&path)?;
    let mut output = crate::output::command_stdout();
    match matches.subcommand() {
        Some(("list", args)) => {
            writeln!(output, "ID\tDATE\tSTATUS\tSECONDS\tFILES\tBYTES\tEVENTS")?;
            let mut statement=db.prepare("SELECT id,day,status,summary,(SELECT count(*) FROM events WHERE run=runs.id) FROM runs ORDER BY id DESC LIMIT ?1")?;
            let rows =
                statement.query_map([args.get_one::<u32>("limit").copied().unwrap()], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })?;
            for row in rows {
                let (id, day, status, summary, events) = row?;
                let summary: Value = summary
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or(Value::Null);
                let seconds = summary["elapsed_ms"]
                    .as_u64()
                    .map(|v| format!("{:.3}", v as f64 / 1000.0))
                    .unwrap_or_else(|| "?".into());
                writeln!(
                    output,
                    "{id}\t{}\t{status}\t{seconds}\t{}\t{}\t{events}",
                    date(day),
                    summary["files"]
                        .as_u64()
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "?".into()),
                    summary["bytes"]
                        .as_u64()
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "?".into()),
                )?;
            }
        }
        Some(("show", args)) => {
            let id = *args.get_one::<i64>("id").unwrap();
            let record = read_run(&db, id)?;
            let events = read_events(&db, id)?;
            if args.get_flag("html") {
                let data = serde_json::to_string(&json!({"run":record,"events":events}))?
                    .replace('<', "\\u003c")
                    .replace('&', "\\u0026");
                output.write_all(
                    include_str!("viewer.html")
                        .replace("__HISTORY_DATA__", &data)
                        .as_bytes(),
                )?;
            } else {
                writeln!(output, "{}", serde_json::to_string_pretty(&record)?)?;
                for event in events {
                    writeln!(
                        output,
                        "{:>10.3}s  {:<18} {}",
                        event["elapsed_us"].as_u64().unwrap_or(0) as f64 / 1e6,
                        event["kind"].as_str().unwrap_or("?"),
                        event["data"]
                    )?;
                }
            }
        }
        Some(("export", args)) => {
            let ids = if let Some(id) = args.get_one::<i64>("id") {
                vec![*id]
            } else {
                db.prepare("SELECT id FROM runs ORDER BY id")?
                    .query_map([], |r| r.get::<_, i64>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            for id in ids {
                writeln!(
                    output,
                    "{}",
                    json!({"type":"transfer","schema":SCHEMA,"run":read_run(&db,id)?})
                )?;
                let mut statement =
                    db.prepare("SELECT data FROM events WHERE run=?1 ORDER BY sequence")?;
                for row in statement.query_map([id], |r| r.get::<_, String>(0))? {
                    writeln!(
                        output,
                        "{}",
                        json!({"type":"event","run":id,"event":serde_json::from_str::<Value>(&row?)?})
                    )?;
                }
            }
        }
        Some(("clear", _)) => {
            // Both or none.
            db.execute_batch("BEGIN; DELETE FROM runs; DELETE FROM learned; COMMIT;")?;
            // Return the freed space; VACUUM's cost follows the kept data.
            db.execute_batch("VACUUM;")?;
            writeln!(output, "Cleared tuning history.")?;
        }
        _ => unreachable!(),
    }
    Ok(0)
}
