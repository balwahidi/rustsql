//! Result rows in the form in which the text protocol sends them. A query without groups is written
//! in this form while its rows are read, without values in between.

use std::cell::RefMut;

use super::*;
use crate::protocol::{write_lenenc_int, write_lenenc_str};
use crate::row_stream::RowStream;
use crate::types::{
    DecimalVal, datetime_to_ymdhms_us, days_to_ymd, format_date, format_datetime, format_time_fsp,
};

/// Where a query may leave its rows as text.
#[derive(Debug, Default)]
pub struct TextRows {
    batch: RefCell<Option<WireTextRowBatch>>,
    /// Takes rows that are in their final order while the query runs.
    stream: RefCell<Option<RowStream>>,
}

impl TextRows {
    pub(crate) fn new(stream: Option<RowStream>) -> Self {
        Self {
            batch: RefCell::default(),
            stream: RefCell::new(stream),
        }
    }

    /// The rows, if the query left them here, and the stream, if some have gone there.
    pub(crate) fn into_parts(self) -> (Option<WireTextRowBatch>, Option<RowStream>) {
        let stream = self.stream.into_inner();
        (self.batch.into_inner(), stream.filter(RowStream::has_begun))
    }

    /// The memory of all that is here.
    pub(crate) fn bytes(&self) -> usize {
        let batch = self.batch.borrow().as_ref().map_or(0, |batch| {
            batch.arena.len() + size_of_val(batch.rows.as_slice())
        });
        batch + self.stream.borrow().as_ref().map_or(0, RowStream::pending)
    }

    /// The stream, if no result has been begun there.
    pub(super) fn stream(&self) -> Option<RefMut<'_, RowStream>> {
        let stream = self.stream.try_borrow_mut().ok()?;
        RefMut::filter_map(stream, |s| s.as_mut().filter(|s| !s.has_begun())).ok()
    }

    pub(super) fn set(&self, batch: WireTextRowBatch) {
        self.batch.replace(Some(batch));
    }
}

/// Appends a row of values. `columns` may be shorter than the row.
pub(crate) fn append_row(out: &mut Vec<u8>, columns: &[ColumnMeta], row: &[Value]) {
    for (i, value) in row.iter().enumerate() {
        append_value(out, columns.get(i), &value_to_eval(value));
    }
}

/// Appends a value as a string with its length, or the mark for `NULL`.
pub(super) fn append_value(out: &mut Vec<u8>, meta: Option<&ColumnMeta>, value: &EvalValue<'_>) {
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
        EvalValue::Decimal(d) => append_decimal(out, *d),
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
        EvalValue::Date(days) => append_date(out, *days),
        EvalValue::DateTime(us) => {
            let has_fraction = us.rem_euclid(1_000_000) != 0;
            // A column or result of a known precision shows that many digits.
            let len = match meta.map(|meta| usize::from(meta.decimals)) {
                Some(fsp @ 1..=6) => 20 + fsp,
                _ if has_fraction => 26,
                _ => 19,
            };
            append_moment(out, *us, len, || format_datetime(*us));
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
            append_str(out, label.as_bytes());
        }
        EvalValue::Text(s) | EvalValue::Json(s) => append_str(out, s.as_bytes()),
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => append_str(out, b),
    }
}

/// Appends a number with `scale` digits after the point and at least `min_digits` in all.
pub(super) fn append_digits(
    out: &mut Vec<u8>,
    negative: bool,
    mut number: u64,
    scale: usize,
    min_digits: usize,
) {
    /// Room for all numbers but those of a very wide `ZEROFILL` column.
    const USUAL: usize = 39;
    let digits = number.checked_ilog10().map_or(1, |log| log as usize + 1);
    let len = digits.max(min_digits) + usize::from(scale > 0) + usize::from(negative);
    let mut start = out.len();
    if len <= USUAL {
        // Zeros whose number is known here are written much faster than others.
        out.extend_from_slice(&[b'0'; USUAL + 1]);
        out[start] = len as u8;
        start += 1;
        out.truncate(start + len);
    } else {
        write_lenenc_int(out, len as u64);
        start = out.len();
        out.resize(start + len, b'0');
    }
    let text = &mut out[start..];
    let mut at = len;
    let mut left = scale;
    while left >= 2 {
        at -= 2;
        text[at..at + 2].copy_from_slice(&PAIRS[(number % 100) as usize]);
        number /= 100;
        left -= 2;
    }
    if left > 0 {
        at -= 1;
        text[at] = b'0' + (number % 10) as u8;
        number /= 10;
    }
    if scale > 0 {
        at -= 1;
        text[at] = b'.';
    }
    while number >= 10 {
        at -= 2;
        text[at..at + 2].copy_from_slice(&PAIRS[(number % 100) as usize]);
        number /= 100;
    }
    if number > 0 {
        text[at - 1] = b'0' + number as u8;
    }
    if negative {
        text[0] = b'-';
    }
}

/// Appends a `DECIMAL` with the digits that are printed.
#[inline]
pub(super) fn append_decimal(out: &mut Vec<u8>, number: DecimalVal) {
    let shown = number.printed();
    if let Some(unscaled) = shown.small()
        && let Ok(digits) = u64::try_from(unscaled.unsigned_abs())
    {
        let scale = usize::from(shown.scale());
        append_digits(out, unscaled < 0, digits, scale, scale + 1);
    } else {
        write_lenenc_str(out, shown.to_string().as_bytes());
    }
}

/// `00` to `99`.
const PAIRS: [[u8; 2]; 100] = {
    let mut pairs = [[0; 2]; 100];
    let mut n = 0;
    while n < 100 {
        pairs[n] = [b'0' + (n / 10) as u8, b'0' + (n % 10) as u8];
        n += 1;
    }
    pairs
};

fn append_date(out: &mut Vec<u8>, days: i32) {
    let (year, month, day) = days_to_ymd(days);
    let Some(year) = usize::try_from(year).ok().filter(|year| *year <= 9999) else {
        return write_lenenc_str(out, format_date(days).as_bytes());
    };
    let [a, b] = PAIRS[year / 100];
    let [c, d] = PAIRS[year % 100];
    let [e, f] = PAIRS[usize::from(month)];
    let [g, h] = PAIRS[usize::from(day)];
    // The first byte is the length.
    out.extend_from_slice(&[10, a, b, c, d, b'-', e, f, b'-', g, h]);
}

/// Appends the first `len` characters of a date and time with 6 fraction digits. `other` gives the
/// text of a year that does not have 4 digits.
fn append_moment(out: &mut Vec<u8>, micros: i64, len: usize, other: impl FnOnce() -> String) {
    let (year, month, day, hour, minute, second, fraction) = datetime_to_ymdhms_us(micros);
    let Some(year) = usize::try_from(year).ok().filter(|year| *year <= 9999) else {
        return write_lenenc_str(out, other().as_bytes());
    };
    let fraction = fraction as usize;
    // The first byte is for the length.
    let mut text = *b" 0000-00-00 00:00:00.000000";
    text[0] = len as u8;
    for (at, pair) in [
        (1, year / 100),
        (3, year % 100),
        (6, month.into()),
        (9, day.into()),
        (12, hour.into()),
        (15, minute.into()),
        (18, second.into()),
        (21, fraction / 10_000),
        (23, fraction / 100 % 100),
        (25, fraction % 100),
    ] {
        text[at..at + 2].copy_from_slice(&PAIRS[pair]);
    }
    out.extend_from_slice(&text[..=len]);
}

/// Appends a string with its length.
#[inline]
pub(super) fn append_str(out: &mut Vec<u8>, s: &[u8]) {
    if s.len() < 251 {
        out.reserve(s.len() + 1);
        out.push(s.len() as u8);
        out.extend_from_slice(s);
    } else {
        write_lenenc_str(out, s);
    }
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

    #[test]
    fn dates_are_written_as_their_text() {
        // Every day of some centuries, and days in the first and the last year and outside of them.
        let days = (-200_000..200_000).chain((-1_000_000..3_100_000).step_by(1_009));
        for days in days {
            assert_eq!(text(&Value::Date(days)), format_date(days));
        }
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
            for (query, is_text) in [
                ("SELECT s, id, d, s FROM T", Some(true)),
                ("SELECT js, late FROM T WHERE ti > 10 OR f < 3", Some(true)),
                ("SELECT dt FROM T WHERE s LIKE '%é' AND g > 0", Some(true)),
                ("SELECT id, tm FROM T ORDER BY s, id", Some(true)),
                ("SELECT id, y FROM T ORDER BY id LIMIT 5, 9", None),
                (
                    "SELECT id, y FROM T ORDER BY d DESC, id LIMIT 7",
                    Some(true),
                ),
                (
                    "SELECT id, y FROM T ORDER BY d + 1 DESC, id LIMIT 3, 7",
                    Some(true),
                ),
                ("SELECT id, y FROM T WHERE b > 9 LIMIT 390, 20", Some(true)),
                ("SELECT id, y FROM T LIMIT 0", Some(true)),
                ("SELECT e, st FROM T ORDER BY id DESC", None),
                ("SELECT ti, vb FROM T WHERE ti BETWEEN 3 AND 9", Some(true)),
                (
                    "SELECT id FROM T WHERE id IN (SELECT id FROM no_key WHERE ti > 0)",
                    Some(true),
                ),
                (
                    "SELECT ti + 1, d / 3, f * 2, -g, LENGTH(s), NOT ti FROM T",
                    Some(true),
                ),
                (
                    "SELECT UPPER(s) u, ti FROM T ORDER BY u, id DESC",
                    Some(true),
                ),
                ("SELECT DISTINCT ti FROM T", None),
                (
                    "SELECT DISTINCT late, e, d / 3 q FROM T ORDER BY q LIMIT 2, 50",
                    Some(true),
                ),
                ("SELECT y FROM T HAVING y > 1950", Some(true)),
                // The rows of a group or of two queries.
                ("SELECT ti, COUNT(*) FROM T GROUP BY ti", Some(false)),
                ("SELECT ti FROM T UNION SELECT y FROM T", Some(false)),
            ] {
                check(s, &query.replace(" T", &format!(" {table}")), is_text);
            }
            assert!(check(s, &format!("SELECT * FROM {table}"), Some(true)) > 300);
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
        for days in [-719_162, -141_428, -1, 0, 19_782, 2_932_896] {
            values.push(Value::Date(days));
            let midnight = i64::from(days) * MICROS_PER_DAY;
            for time in [0, 1, 999_999, 1_000_000, 86_399_120_000, 86_399_999_999] {
                values.push(Value::DateTime(midnight + time));
            }
        }
        for value in values {
            assert_eq!(text(&value), value.to_string(), "{value:?}");
        }
    }

    #[test]
    fn numbers_of_every_length_have_all_their_digits() {
        let powers = (0..20).map(|n| 10u64.pow(n));
        let numbers = powers.flat_map(|n| [n - 1, n, n + 1, n.saturating_mul(9)]);
        for number in numbers.chain([u64::MAX]) {
            for (negative, sign) in [(false, ""), (true, "-")] {
                for scale in 0..=30 {
                    let mut out = b"before".to_vec();
                    append_digits(&mut out, negative, number, scale, scale + 1);
                    let digits = format!("{number:0width$}", width = scale + 1);
                    let (whole, fraction) = digits.split_at(digits.len() - scale);
                    let point = if scale > 0 { "." } else { "" };
                    let wanted = format!("{sign}{whole}{point}{fraction}");
                    assert_eq!(out[..6], *b"before");
                    assert_eq!(usize::from(out[6]), wanted.len(), "length of {wanted}");
                    assert_eq!(out[7..], *wanted.as_bytes(), "{wanted}");
                }
            }
            for width in [1, 2, 19, 20, 38, 39, 40, 41, 250, 251, 255] {
                let (mut out, mut wanted) = (Vec::new(), Vec::new());
                append_digits(&mut out, false, number, 0, width);
                write_lenenc_str(&mut wanted, format!("{number:0width$}").as_bytes());
                assert_eq!(out, wanted, "{number} with {width} digits");
            }
        }
    }
}
