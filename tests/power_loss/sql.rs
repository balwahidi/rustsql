//! For workloads that write through SQL: the facts that a database holds, a session whose steps
//! go into the ledger, and the checks of a recovered data directory in `root/db`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::Path;

use rustsql::{QueryOutput, Session};

use crate::harness::{Ledger, State, difference};

pub const DATA_DIR: &str = "db";
/// The table that [`go_on`] writes to.
const PROBE: &str = "pl_probe";

pub fn rows(session: &mut Session, sql: &str) -> Result<(Vec<String>, Vec<Vec<String>>), String> {
    match session.execute_one(sql) {
        Ok(QueryOutput::Rows { columns, rows, .. }) => Ok((
            columns.iter().map(|c| c.name.clone()).collect(),
            rows.iter()
                .map(|row| row.iter().map(ToString::to_string).collect())
                .collect(),
        )),
        Ok(_) => Ok((Vec::new(), Vec::new())),
        Err(err) => Err(format!("{sql}: {err}")),
    }
}

pub fn run(session: &mut Session, sql: &str) {
    if let Err(err) = session.execute_one(sql) {
        let start: String = sql.chars().take(200).collect();
        panic!("{start}\n  -> {err}");
    }
}

/// A value as a fact keeps it: long ones by their length and hash.
fn short(value: &str) -> String {
    if value.len() <= 40 {
        return value.to_owned();
    }
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    let start: String = value.chars().take(16).collect();
    format!("{start}..({} bytes, {:x})", value.len(), hasher.finish())
}

/// The name of the fact for the row of `table` with this primary key.
pub fn row_key(table: &str, key: &[&str]) -> String {
    format!("{table}/{}", key.join(","))
}

/// The fact for a row: all its values in the order of the columns.
pub fn row_fact(values: &[&str]) -> String {
    values
        .iter()
        .map(|v| short(v))
        .collect::<Vec<_>>()
        .join("|")
}

struct Index {
    name: String,
    columns: Vec<String>,
    fulltext: bool,
    /// Of the first part, if that is not a column.
    expression: Option<String>,
}

fn indexes(session: &mut Session, table: &str) -> Result<Vec<Index>, String> {
    let (_, keys) = rows(session, &format!("SHOW INDEX FROM `{table}`"))?;
    let mut indexes: Vec<Index> = Vec::new();
    for key in keys {
        let (name, column) = (key[2].clone(), key[4].clone());
        match indexes.iter_mut().find(|index| index.name == name) {
            Some(index) => index.columns.push(column),
            None => indexes.push(Index {
                name,
                columns: vec![column],
                fulltext: key[10] == "FULLTEXT",
                expression: (key[4] == "NULL").then(|| key[14].clone()),
            }),
        }
    }
    Ok(indexes)
}

fn definition(session: &mut Session, table: &str) -> Result<String, String> {
    let definition = rows(session, &format!("SHOW CREATE TABLE `{table}`"))?.1[0][1].clone();
    let words: Vec<&str> = definition
        .split(' ')
        .filter(|word| !word.starts_with("AUTO_INCREMENT="))
        .collect();
    Ok(words.join(" "))
}

fn quoted(columns: &[String]) -> String {
    let quoted: Vec<String> = columns.iter().map(|c| format!("`{c}`")).collect();
    quoted.join(", ")
}

/// The views and triggers of the current database, and each table: its definition and its rows
/// by primary key. With `checked`, also that every index finds the same rows and that
/// `CHECK TABLE` is content.
pub fn state(session: &mut Session, checked: bool) -> Result<State, String> {
    let mut state = State::new();
    for trigger in rows(session, "SHOW TRIGGERS")?.1 {
        state.insert(format!("trigger {}", trigger[0]), trigger[1..5].join("|"));
    }
    for table in rows(session, "SHOW FULL TABLES")?.1 {
        let (table, kind) = (&table[0], &table[1]);
        if kind == "VIEW" {
            let view = rows(session, &format!("SHOW CREATE VIEW `{table}`"))?.1;
            state.insert(format!("view {table}"), view[0][1].clone());
            continue;
        }
        state.insert(format!("table {table}"), definition(session, table)?);
        let indexes = indexes(session, table)?;
        let primary = indexes
            .iter()
            .find(|index| index.name == "PRIMARY")
            .ok_or_else(|| format!("{table} has no primary key"))?;
        let select = format!(
            "SELECT * FROM `{table}` ORDER BY {}",
            quoted(&primary.columns)
        );
        let (columns, all) = rows(session, &select)?;
        for row in &all {
            let key: Vec<&str> = primary
                .columns
                .iter()
                .map(|name| {
                    let at = columns.iter().position(|c| c == name).expect("its column");
                    row[at].as_str()
                })
                .collect();
            let values: Vec<&str> = row.iter().map(String::as_str).collect();
            if state
                .insert(row_key(table, &key), row_fact(&values))
                .is_some()
            {
                return Err(format!("two rows of {table} have the key {key:?}"));
            }
        }
        if !checked {
            continue;
        }
        let mut sorted = all;
        sorted.sort();
        // `CHECK TABLE` below reads the full-text indexes.
        for index in indexes
            .iter()
            .filter(|index| index.name != "PRIMARY" && !index.fulltext)
        {
            // A condition that all rows with a value meet, so that the plan reads the index.
            let (first, least) = match &index.expression {
                Some(expression) => (format!("({expression})"), "''".to_owned()),
                None => {
                    let first = &index.columns[0];
                    let at = columns.iter().position(|c| c == first).expect("its column");
                    let numbers: Result<Vec<i64>, _> =
                        sorted.iter().map(|row| row[at].parse()).collect();
                    let least = match numbers {
                        Ok(numbers) => numbers.into_iter().min().unwrap_or(0).to_string(),
                        Err(_) => "''".to_owned(),
                    };
                    (format!("`{first}`"), least)
                }
            };
            let select = format!(
                "SELECT * FROM `{table}` FORCE INDEX (`{}`) WHERE {first} >= {least}",
                index.name,
            );
            let plan = rows(session, &format!("EXPLAIN {select}"))?.1;
            if !sorted.is_empty() && !plan[0].contains(&index.name) {
                return Err(format!("{select} does not use the index: {plan:?}"));
            }
            let mut found = rows(session, &select)?.1;
            found.sort();
            if found != sorted {
                return Err(format!(
                    "index {} of {table} finds {} rows of {}, or other ones",
                    index.name,
                    found.len(),
                    sorted.len()
                ));
            }
        }
        let checks = rows(session, &format!("CHECK TABLE `{table}`"))?.1;
        if checks.last().is_none_or(|row| row[3] != "OK") {
            return Err(format!("CHECK TABLE {table}: {checks:?}"));
        }
    }
    Ok(state)
}

pub fn open(dir: &Path) -> Result<Session, String> {
    Session::open(dir).map_err(|err| format!("the database does not open: {err}"))
}

/// Opens `root/db`, reads all of it through each index, and checks the directory as
/// `rustsql check` does.
pub fn recover(root: &Path) -> Result<State, String> {
    let dir = root.join(DATA_DIR);
    let found = state(&mut open(&dir)?, true)?;
    rustsql::integrity_check(&dir).map_err(|err| format!("rustsql check: {err}"))?;
    Ok(found)
}

/// A session whose statements are steps in the ledger.
pub struct Steps<'a> {
    pub session: Session,
    ledger: &'a Ledger,
    /// What the database holds after the last step.
    pub state: State,
    read: ReadState,
}

/// Reads the facts that the steps of a workload are about.
pub type ReadState = fn(&mut Session) -> Result<State, String>;

fn all_of_it(session: &mut Session) -> Result<State, String> {
    state(session, false)
}

impl<'a> Steps<'a> {
    pub fn new(session: Session, ledger: &'a Ledger) -> Self {
        Steps::reading(session, ledger, all_of_it)
    }

    /// Steps of which `read` tells what they changed.
    pub fn reading(mut session: Session, ledger: &'a Ledger, read: ReadState) -> Self {
        let state = read(&mut session).expect("read the database");
        Steps {
            session,
            ledger,
            state,
            read,
        }
    }

    /// Runs statements of which only the last one commits: one autocommit statement, or a
    /// transaction from `BEGIN` to `COMMIT` or `ROLLBACK`.
    pub fn step(&mut self, statements: &[impl AsRef<str>]) {
        let step = self.ledger.begin();
        for sql in statements {
            run(&mut self.session, sql.as_ref());
        }
        let after = (self.read)(&mut self.session).expect("read the database");
        let change = difference(&self.state, &after);
        self.ledger.confirm(step, change);
        self.state = after;
    }
}

/// Writes one more row to the database that recovered to `found`, and reads all of it back after
/// a reopen.
pub fn go_on(root: &Path, ledger: &Ledger, found: &State) -> Result<(), String> {
    let dir = root.join(DATA_DIR);
    let mut session = open(&dir)?;
    let mut want = found.clone();
    let mut write = |sql: String, fact: Option<(String, String)>| {
        let step = ledger.begin();
        run(&mut session, &sql);
        // The definition of a new table is only known by asking.
        let (name, fact) = fact.unwrap_or_else(|| {
            let table = definition(&mut session, PROBE).expect("the new table");
            (format!("table {PROBE}"), table)
        });
        ledger.confirm(step, vec![(name.clone(), Some(fact.clone()))]);
        want.insert(name, fact);
    };
    if !found.contains_key(&format!("table {PROBE}")) {
        write(
            format!("CREATE TABLE {PROBE} (id INT PRIMARY KEY, v INT)"),
            None,
        );
    }
    let rows = format!("{PROBE}/");
    let id = (found.keys().filter(|k| k.starts_with(&rows)).count() + 1).to_string();
    write(
        format!("INSERT INTO {PROBE} VALUES ({id}, {id})"),
        Some((row_key(PROBE, &[&id]), row_fact(&[&id, &id]))),
    );
    drop(session);
    let found = state(&mut open(&dir)?, false)?;
    if found != want {
        let wrong = difference(&want, &found);
        return Err(format!("after one more write and a reopen: {wrong:?}"));
    }
    Ok(())
}
