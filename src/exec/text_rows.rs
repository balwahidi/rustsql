//! Result rows in the form in which the text protocol sends them. A query over plain columns is
//! written in this form while its table is read, without values in between.

use std::cell::Cell;

use super::scan::RowRef;
use super::*;
use crate::protocol::write_lenenc_str;
use crate::types::{format_date, format_datetime, format_time_fsp};

/// Where a query may leave its rows as text.
#[derive(Debug)]
pub struct TextRows {
    batch: RefCell<WireTextRowBatch>,
    used: Cell<bool>,
}

impl Default for TextRows {
    fn default() -> Self {
        Self {
            batch: RefCell::new(WireTextRowBatch {
                arena: Vec::new(),
                rows: Vec::new(),
            }),
            used: Cell::new(false),
        }
    }
}

impl TextRows {
    /// The rows, if the query left them here.
    pub fn into_batch(self) -> Option<WireTextRowBatch> {
        self.used.get().then(|| self.batch.into_inner())
    }
}

/// Writes rows that consist of some columns of a table row.
#[derive(Clone, Copy)]
pub(super) struct TextOutput<'a> {
    rows: &'a TextRows,
    /// The columns to write, and what they are in the result.
    columns: &'a [usize],
    metas: &'a [ColumnMeta],
}

impl<'a> TextOutput<'a> {
    pub(super) fn new(rows: &'a TextRows, columns: &'a [usize], metas: &'a [ColumnMeta]) -> Self {
        Self {
            rows,
            columns,
            metas,
        }
    }

    pub(super) fn columns(&self) -> &'a [usize] {
        self.columns
    }

    /// Lets `fill` write rows. They count only if it returns `true`.
    pub(super) fn write(
        &self,
        fill: impl FnOnce(&mut WireTextRowBatch) -> Result<bool, SqlError>,
    ) -> Result<bool, SqlError> {
        let mut batch = self.rows.batch.borrow_mut();
        batch.arena.clear();
        batch.rows.clear();
        let written = fill(&mut batch)?;
        self.rows.used.set(written);
        Ok(written)
    }

    pub(super) fn add(
        &self,
        row: &RowRef<'_>,
        batch: &mut WireTextRowBatch,
    ) -> Result<(), SqlError> {
        let start = batch.arena.len();
        for (&column, meta) in self.columns.iter().zip(self.metas) {
            append_value(&mut batch.arena, Some(meta), &row.column(column)?);
        }
        batch.rows.push((start, batch.arena.len() - start));
        Ok(())
    }

    /// Writes rows that have been read already.
    pub(super) fn write_all<'r>(
        &self,
        rows: impl Iterator<Item = &'r Vec<Value>>,
        ctx: EvalCtx<'_>,
    ) -> Result<(), SqlError> {
        self.write(|batch| {
            for (i, row) in rows.enumerate() {
                if i.is_multiple_of(256) {
                    ctx.check_cancelled()?;
                }
                self.add(&RowRef::values(row), batch)?;
            }
            Ok(true)
        })
        .map(|_| ())
    }
}

/// Appends a row of values. `columns` may be shorter than the row.
pub(crate) fn append_row(out: &mut Vec<u8>, columns: &[ColumnMeta], row: &[Value]) {
    for (i, value) in row.iter().enumerate() {
        append_value(out, columns.get(i), &value_to_eval(value));
    }
}

/// Appends a value as a string with its length, or the mark for `NULL`.
fn append_value(out: &mut Vec<u8>, meta: Option<&ColumnMeta>, value: &EvalValue<'_>) {
    match value {
        EvalValue::Null => out.push(0xFB),
        EvalValue::Int(n) => match u64::try_from(n.unsigned_abs()) {
            Ok(digits) => append_digits(out, *n < 0, digits, 0, 1),
            Err(_) => write_lenenc_str(out, n.to_string().as_bytes()),
        },
        EvalValue::UInt(n) => {
            let width = meta
                .filter(|meta| meta.zerofill)
                .and_then(|meta| meta.display_width);
            append_digits(out, false, *n, 0, width.map_or(1, usize::from));
        }
        EvalValue::Bool(b) => append_digits(out, false, u64::from(*b), 0, 1),
        EvalValue::Decimal(d) => {
            let shown = d.rounded();
            let unscaled = shown.unscaled();
            match u64::try_from(unscaled.unsigned_abs()) {
                Ok(digits) => {
                    let scale = usize::from(shown.scale());
                    append_digits(out, unscaled < 0, digits, scale, scale + 1);
                }
                Err(_) => write_lenenc_str(out, shown.to_string().as_bytes()),
            }
        }
        EvalValue::Float(v) => {
            // A function result with a fixed number of decimals, such as `PI()`.
            let decimals = meta
                .filter(|meta| meta.length.is_some() && meta.decimals < 31)
                .map(|meta| usize::from(meta.decimals));
            let text = match decimals {
                Some(decimals) => format!("{v:.decimals$}"),
                None => Value::Float(*v).to_string(),
            };
            write_lenenc_str(out, text.as_bytes());
        }
        EvalValue::Float32(v) => write_lenenc_str(out, Value::Float32(*v).to_string().as_bytes()),
        EvalValue::Date(days) => write_lenenc_str(out, format_date(*days).as_bytes()),
        EvalValue::DateTime(us) => {
            let mut text = format_datetime(*us);
            // A column or result of a known precision shows that many digits.
            if let Some(fsp) = meta.map(|meta| usize::from(meta.decimals))
                && (1..=6).contains(&fsp)
            {
                if text.len() == 19 {
                    text.push_str(".000000");
                }
                text.truncate(20 + fsp);
            }
            write_lenenc_str(out, text.as_bytes());
        }
        EvalValue::Time(us) => {
            let fsp = meta.map_or(0, |meta| meta.decimals.min(6));
            write_lenenc_str(out, format_time_fsp(*us, fsp).as_bytes());
        }
        EvalValue::Year(y) => append_digits(out, false, u64::from(*y), 0, 4),
        EvalValue::Bit { value, width } => {
            write_lenenc_str(out, &bit_to_be_bytes(*value, *width));
        }
        EvalValue::Enum { label, .. } | EvalValue::Set { label, .. } => {
            write_lenenc_str(out, label.as_bytes());
        }
        EvalValue::Text(s) => write_lenenc_str(out, s.as_bytes()),
        EvalValue::Json(s) => write_lenenc_str(out, s.as_bytes()),
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => write_lenenc_str(out, b),
    }
}

/// Appends a number with `scale` digits after the point and at least `min_digits` in all.
fn append_digits(
    out: &mut Vec<u8>,
    negative: bool,
    mut number: u64,
    scale: usize,
    min_digits: usize,
) {
    /// More than the sign, the point and the digits of any width that a column can have.
    const ROOM: usize = 272;
    let mut text = [0u8; ROOM];
    let mut at = ROOM;
    let mut digits = 0;
    while number > 0 || digits < min_digits {
        if digits == scale && scale > 0 {
            at -= 1;
            text[at] = b'.';
        }
        at -= 1;
        text[at] = b'0' + (number % 10) as u8;
        number /= 10;
        digits += 1;
    }
    if negative {
        at -= 1;
        text[at] = b'-';
    }
    write_lenenc_str(out, &text[at..]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::SharedCatalog;
    use crate::session::{Session, WireQueryOutput};

    fn text(value: &Value) -> String {
        let mut out = Vec::new();
        append_row(&mut out, &[], std::slice::from_ref(value));
        assert_eq!(usize::from(out[0]), out.len() - 1, "length of {value:?}");
        String::from_utf8(out[1..].to_vec()).unwrap()
    }

    fn exec(s: &mut Session, sql: &str) -> QueryOutput {
        s.execute_one(sql)
            .unwrap_or_else(|e| panic!("{} {}: {sql}", e.errno, e.message))
    }

    /// Compares the rows that a client gets with the encoded values of the same query. `is_text`
    /// tells whether they have to be written as text, if that matters.
    fn check(s: &mut Session, sql: &str, is_text: Option<bool>) -> usize {
        let QueryOutput::Rows { columns, rows } = exec(s, sql) else {
            panic!("{sql}: no rows");
        };
        let expected: Vec<Vec<u8>> = rows
            .iter()
            .map(|row| {
                let mut out = Vec::new();
                append_row(&mut out, &columns, row);
                out
            })
            .collect();
        let sent = match s.execute_one_wire(sql) {
            Ok(WireQueryOutput::WireTextRows { columns: c, batch }) => {
                assert_ne!(is_text, Some(false), "{sql} was written as text");
                assert_eq!(c, columns, "{sql}");
                let row = |&(start, len): &(usize, usize)| batch.arena[start..start + len].to_vec();
                batch.rows.iter().map(row).collect()
            }
            Ok(WireQueryOutput::Rows {
                columns: c,
                rows: r,
            }) => {
                assert_ne!(is_text, Some(true), "{sql} was not written as text");
                assert_eq!((&c, &r), (&columns, &rows), "{sql}");
                expected.clone()
            }
            other => panic!("{sql}: {other:?}"),
        };
        assert!(sent == expected, "{sql}");
        sent.len()
    }

    const TABLES: [(&str, &str); 3] = [
        ("t", "id INT PRIMARY KEY"),
        // Rows are not stored by a key that is this long or text.
        ("heap", "id VARCHAR(30) PRIMARY KEY"),
        ("no_key", "id INT"),
    ];

    fn load(s: &mut Session) {
        for (table, key) in TABLES {
            exec(
                s,
                &format!(
                    "CREATE TABLE {table} ({key}, ti TINYINT, z INT(6) UNSIGNED ZEROFILL, \
                     b BIGINT UNSIGNED, d DECIMAL(12,4), f FLOAT, g DOUBLE, da DATE, \
                     dt DATETIME(3), tm TIME(2), y YEAR, bi BIT(12), e ENUM('x','why'), \
                     st SET('p','q','r'), s VARCHAR(400), vb VARBINARY(20), js JSON, KEY k (ti))"
                ),
            );
            let values: Vec<String> = (0..400)
                .map(|n| {
                    if n % 10 == 3 {
                        return format!("({n}{})", ",NULL".repeat(16));
                    }
                    format!(
                        "({n},{},{},{},{}.{:04},{},{},'2026-{:02}-11','2026-01-02 03:04:05.{:03}',\
                         '-{}:01:02.5',{},b'{:b}',{},'{}','{}',x'00{:02x}',\'{{\"a\": {n}}}\')",
                        n % 100 - 50,
                        n * 31,
                        u64::MAX - n as u64,
                        n - 200,
                        n * 7,
                        f64::from(n) / 3.0,
                        f64::from(n) * 1e17,
                        n % 12 + 1,
                        n,
                        n,
                        1901 + n % 200,
                        n * 5,
                        n % 2 + 1,
                        ["", "p", "q,r", "p,q,r"][n as usize % 4],
                        "é".repeat(n as usize % 300),
                        n % 256
                    )
                })
                .collect();
            exec(
                s,
                &format!("INSERT INTO {table} VALUES {}", values.join(",")),
            );
            exec(
                s,
                &format!("ALTER TABLE {table} ADD COLUMN late VARCHAR(9) DEFAULT 'later'"),
            );
        }
    }

    fn check_all(s: &mut Session) {
        for (table, _) in TABLES {
            // Rows that are not stored by their key are sorted before they are sent.
            let text = (table != "heap").then_some(true);
            for (query, is_text) in [
                ("SELECT s, id, d, s FROM T", text),
                ("SELECT js, late FROM T WHERE ti > 10 OR f < 3", text),
                ("SELECT dt FROM T WHERE s LIKE '%é' AND g > 0", text),
                ("SELECT id, tm FROM T ORDER BY s, id", Some(true)),
                ("SELECT id, y FROM T ORDER BY id LIMIT 5, 9", None),
                ("SELECT id, y FROM T ORDER BY d DESC, id LIMIT 7", None),
                ("SELECT id, y FROM T WHERE b > 9 LIMIT 390, 20", None),
                ("SELECT e, st FROM T ORDER BY id DESC", None),
                ("SELECT ti, vb FROM T WHERE ti BETWEEN 3 AND 9", None),
                (
                    "SELECT id FROM T WHERE id IN (SELECT id FROM no_key WHERE ti > 0)",
                    None,
                ),
                // Not the columns of a row.
                ("SELECT ti + 1 FROM T", Some(false)),
                ("SELECT DISTINCT ti FROM T", Some(false)),
                ("SELECT ti, COUNT(*) FROM T GROUP BY ti", Some(false)),
                ("SELECT ti FROM T UNION SELECT y FROM T", Some(false)),
                ("SELECT y FROM T HAVING y > 1950", Some(false)),
            ] {
                check(s, &query.replace(" T", &format!(" {table}")), is_text);
            }
            assert!(check(s, &format!("SELECT * FROM {table}"), text) > 300);
            let none = format!("SELECT id FROM {table} WHERE ti = 99 AND b > 0");
            assert_eq!(check(s, &none, None), 0);
        }
        for query in [
            "SELECT * FROM v",
            "SELECT late, id FROM v WHERE id > 7",
            "SELECT x.id, x.s FROM (SELECT id, s FROM t WHERE ti > 0) x",
            "SELECT t.id, h.late FROM t JOIN heap h ON h.id = t.id ORDER BY t.id",
            "WITH c AS (SELECT id, dt FROM t) SELECT dt, id FROM c",
            "SELECT id, (SELECT late FROM heap WHERE heap.id = t.id) FROM t",
        ] {
            check(s, query, None);
        }
    }

    #[test]
    fn clients_get_the_text_of_the_values() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rustsql_text_rows_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        for sc in [SharedCatalog::open(&dir).unwrap(), SharedCatalog::new()] {
            let config = SessionConfig {
                database: Some("app".to_owned()),
                max_sql_bytes: 1 << 20,
                ..SessionConfig::default()
            };
            let mut s = Session::with_shared_catalog(config.clone(), sc.clone());
            exec(&mut s, "CREATE DATABASE IF NOT EXISTS app");
            load(&mut s);
            exec(
                &mut s,
                "CREATE VIEW v AS SELECT id, late, s FROM t WHERE ti > -20",
            );
            check_all(&mut s);

            // Changes of this transaction and of others since its snapshot.
            exec(&mut s, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
            let mut other = Session::with_shared_catalog(config, sc);
            for (table, _) in TABLES {
                exec(&mut other, &format!("DELETE FROM {table} WHERE ti = 5"));
                exec(
                    &mut other,
                    &format!("UPDATE {table} SET s = 'new' WHERE ti = 6"),
                );
                exec(
                    &mut s,
                    &format!("UPDATE {table} SET late = 'mine' WHERE ti = 7"),
                );
                exec(&mut s, &format!("DELETE FROM {table} WHERE ti = 8"));
            }
            check_all(&mut s);
            exec(&mut s, "COMMIT");
            check_all(&mut s);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn numbers_are_written_as_they_are_displayed() {
        let mut values = Vec::new();
        for n in [0, 1, 9, 10, 99, 100, 12_345, i64::MAX] {
            for n in [n, -n, -n - 1] {
                values.push(Value::BigInt(n));
                for scale in [0, 1, 2, 5, 19, 30] {
                    values.push(Value::Decimal(DecimalVal::new(i128::from(n), scale)));
                    values.push(Value::Decimal(DecimalVal::new(i128::from(n) << 60, scale)));
                    values.push(Value::Decimal(DecimalVal::with_shown(
                        i128::from(n),
                        scale,
                        scale / 2,
                    )));
                }
            }
            values.push(Value::UInt(n as u64));
            values.push(Value::Year(n as u16 % 10_000));
        }
        values.extend([
            Value::UInt(u64::MAX),
            Value::TinyInt(-128),
            Value::Float(-0.5),
            Value::Float32(1.5e20),
        ]);
        for value in values {
            assert_eq!(text(&value), value.to_string(), "{value:?}");
        }
    }
}
