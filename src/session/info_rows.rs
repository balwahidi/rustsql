//! Rows that both `SHOW` and `INFORMATION_SCHEMA` give: character sets, collations and indexes.

use super::*;
use crate::catalog::{charsets, collations};

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn yes_or_empty(yes: bool) -> Value {
    text(if yes { "Yes" } else { "" })
}

/// The rows of `SHOW COLLATION` and `INFORMATION_SCHEMA.COLLATIONS`.
fn collation_rows() -> Vec<Vec<Value>> {
    collations()
        .iter()
        .map(|c| {
            vec![
                text(c.name),
                text(c.charset),
                Value::BigInt(i64::from(c.id)),
                yes_or_empty(c.is_default),
                text("Yes"),
                Value::BigInt(c.sort_len),
                text(c.pad_attribute),
            ]
        })
        .collect()
}

/// `rows` whose first column matches the pattern of `SHOW ... LIKE`, under the names `columns`.
fn show_rows(
    mut rows: Vec<Vec<Value>>,
    like: Option<&str>,
    columns: &[(&str, ColumnType)],
) -> QueryOutput {
    if let Some(pattern) = like {
        rows.retain(
            |row| matches!(&row[0], Value::Text(name) if sql_like_match(name, pattern, '\\')),
        );
    }
    QueryOutput::Rows {
        columns: columns
            .iter()
            .map(|&(name, col_type)| ColumnMeta::new(name, "", col_type, true, false))
            .collect(),
        rows,
    }
}

pub(super) fn show_collation(like: Option<&str>) -> QueryOutput {
    show_rows(
        collation_rows(),
        like,
        &[
            ("Collation", ColumnType::Varchar(64)),
            ("Charset", ColumnType::Varchar(64)),
            ("Id", ColumnType::BigInt),
            ("Default", ColumnType::Varchar(3)),
            ("Compiled", ColumnType::Varchar(3)),
            ("Sortlen", ColumnType::BigInt),
            ("Pad_attribute", ColumnType::Varchar(16)),
        ],
    )
}

pub(super) fn show_charset(like: Option<&str>) -> QueryOutput {
    let rows = charsets()
        .map(|c| {
            vec![
                text(c.name),
                text(c.description),
                text(c.default_collation),
                Value::BigInt(i64::from(c.max_bytes)),
            ]
        })
        .collect();
    show_rows(
        rows,
        like,
        &[
            ("Charset", ColumnType::Varchar(64)),
            ("Description", ColumnType::Varchar(128)),
            ("Default collation", ColumnType::Varchar(64)),
            ("Maxlen", ColumnType::BigInt),
        ],
    )
}

/// `INFORMATION_SCHEMA.CHARACTER_SETS` and `COLLATIONS`.
pub(super) fn charset_tables() -> [(String, Table); 2] {
    let charset_rows = charsets()
        .map(|c| {
            vec![
                text(c.name),
                text(c.default_collation),
                text(c.description),
                Value::BigInt(i64::from(c.max_bytes)),
            ]
        })
        .collect();
    let table = |name: &str, columns: &[(&str, ColumnType, bool)], rows| {
        (name.to_owned(), make_virtual_table(name, columns, rows))
    };
    [
        table(
            "CHARACTER_SETS",
            &[
                ("CHARACTER_SET_NAME", ColumnType::Varchar(64), true),
                ("DEFAULT_COLLATE_NAME", ColumnType::Varchar(64), true),
                ("DESCRIPTION", ColumnType::Varchar(2048), true),
                ("MAXLEN", ColumnType::BigInt, true),
            ],
            charset_rows,
        ),
        table(
            "COLLATIONS",
            &[
                ("COLLATION_NAME", ColumnType::Varchar(64), true),
                ("CHARACTER_SET_NAME", ColumnType::Varchar(64), true),
                ("ID", ColumnType::BigInt, true),
                ("IS_DEFAULT", ColumnType::Varchar(3), true),
                ("IS_COMPILED", ColumnType::Varchar(3), true),
                ("SORTLEN", ColumnType::BigInt, true),
                ("PAD_ATTRIBUTE", ColumnType::Varchar(16), true),
            ],
            collation_rows(),
        ),
    ]
}

/// One key part of an index.
struct KeyPartRow {
    non_unique: Value,
    index: Value,
    seq: Value,
    column: Value,
    direction: Value,
    cardinality: Value,
    prefix: Value,
    nullable: Value,
    index_type: Value,
    comment: Value,
    visible: Value,
    expression: Value,
}

/// The key parts of every index of a table, in the order in which MySQL lists them.
fn key_part_rows(schema: &TableSchema, rows: u64, stats: Option<&TableStats>) -> Vec<KeyPartRow> {
    let nullable = |column: &ColumnDef| text(if column.not_null { "" } else { "YES" });
    let cardinality = |index: &str, parts: usize| {
        let distinct = stats.and_then(|s| s.index_prefix_ndv(index, parts));
        Value::BigInt(distinct.unwrap_or(rows) as i64)
    };
    let descends = |index: &str, part: usize| {
        let extra = schema.index_extra(index);
        extra.is_some_and(|e| part < 64 && e.descending & (1 << part) != 0)
    };
    let direction = |index: &str, part| text(if descends(index, part) { "D" } else { "A" });
    let comment = |index: &str| text(schema.index_extra(index).map_or("", |e| e.comment.as_str()));
    let visible = |index: &str| {
        let is_invisible = schema.index_extra(index).is_some_and(|e| e.invisible);
        text(if is_invisible { "NO" } else { "YES" })
    };
    let mut out = Vec::new();
    for (part, &column) in schema.pk_cols().iter().enumerate() {
        let column = &schema.columns[column];
        out.push(KeyPartRow {
            non_unique: Value::BigInt(0),
            index: text("PRIMARY"),
            seq: Value::BigInt(part as i64 + 1),
            column: text(&column.name),
            direction: direction("PRIMARY", part),
            cardinality: cardinality("PRIMARY", part + 1),
            prefix: Value::Null,
            nullable: nullable(column),
            index_type: text("BTREE"),
            comment: comment("PRIMARY"),
            visible: visible("PRIMARY"),
            expression: Value::Null,
        });
    }
    for index in schema.indexes_as_listed() {
        for (part, key_part) in index.key_parts.iter().enumerate() {
            let (column, prefix, nullable, expression) = match key_part {
                IndexKeyPart::Column {
                    col_idx,
                    prefix_len,
                } => {
                    let column = &schema.columns[*col_idx];
                    (
                        text(&column.name),
                        prefix_len.map_or(Value::Null, |n| Value::BigInt(i64::from(n))),
                        nullable(column),
                        Value::Null,
                    )
                }
                IndexKeyPart::Expr { expr_sql, .. } => {
                    (Value::Null, Value::Null, text("YES"), text(expr_sql))
                }
            };
            out.push(KeyPartRow {
                non_unique: Value::BigInt(i64::from(!index.unique)),
                index: text(&index.name),
                seq: Value::BigInt(part as i64 + 1),
                column,
                direction: if index.is_fulltext() {
                    Value::Null
                } else {
                    direction(&index.name, part)
                },
                cardinality: cardinality(&index.name, part + 1),
                prefix,
                nullable,
                index_type: text(index.kind.as_sql()),
                comment: comment(&index.name),
                visible: visible(&index.name),
                expression,
            });
        }
    }
    out
}

/// The rows of `SHOW INDEX`.
pub(super) fn show_index_rows(
    schema: &TableSchema,
    rows: u64,
    stats: Option<&TableStats>,
) -> Vec<Vec<Value>> {
    key_part_rows(schema, rows, stats)
        .into_iter()
        .map(|part| {
            vec![
                text(&schema.name),
                part.non_unique,
                part.index,
                part.seq,
                part.column,
                part.direction,
                part.cardinality,
                part.prefix,
                Value::Null,
                part.nullable,
                part.index_type,
                text(""),
                part.comment,
                part.visible,
                part.expression,
            ]
        })
        .collect()
}

/// The rows of `INFORMATION_SCHEMA.STATISTICS` for a table of `db`.
pub(super) fn statistics_rows<'t>(
    db: &'t str,
    schema: &'t TableSchema,
    rows: u64,
    stats: Option<&TableStats>,
) -> impl Iterator<Item = Vec<Value>> + use<'t> {
    key_part_rows(schema, rows, stats)
        .into_iter()
        .map(move |part| {
            vec![
                text("def"),
                text(db),
                text(&schema.name),
                part.non_unique,
                text(db),
                part.index,
                part.seq,
                part.column,
                part.direction,
                part.cardinality,
                part.prefix,
                Value::Null,
                part.nullable,
                part.index_type,
                text(""),
                part.comment,
                part.visible,
                part.expression,
            ]
        })
}
