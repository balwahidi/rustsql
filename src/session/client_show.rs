//! `SHOW` statements that list things with no storage of their own, and `SHOW ... WHERE`.

use super::Session;
use crate::ast::{Expr, ShowKind, Statement};
use crate::catalog::{ColumnDef, TableSchema};
use crate::collation::Collation;
use crate::error::{ErrorCategory, SqlError};
use crate::exec::eval_single_table_where;
use crate::types::{ColumnMeta, ColumnType, QueryOutput, Value};

fn text_columns(names: &[&str]) -> Vec<ColumnMeta> {
    names
        .iter()
        .map(|name| ColumnMeta::new(*name, "", ColumnType::Varchar(256), false, false))
        .collect()
}

fn text_rows(rows: &[&[&str]]) -> Vec<Vec<Value>> {
    rows.iter()
        .map(|row| row.iter().map(|v| Value::Text((*v).to_owned())).collect())
        .collect()
}

impl Session {
    /// The statements that read the diagnostics of the one before, which must not clear them.
    pub(super) fn exec_show_diagnostics(&self, stmt: &Statement<'_>) -> Option<QueryOutput> {
        let Statement::ShowExtra { kind, .. } = stmt else {
            return None;
        };
        let errors = |w: &&super::WarningEntry| w.level == "Error";
        let count = |name: &str, n: usize| QueryOutput::Rows {
            columns: vec![ColumnMeta::new(name, "", ColumnType::BigInt, false, false)],
            rows: vec![vec![Value::BigInt(n as i64)]],
        };
        Some(match kind {
            ShowKind::CountWarnings => count("@@session.warning_count", self.last_warnings.len()),
            ShowKind::CountErrors => count(
                "@@session.error_count",
                self.last_warnings.iter().filter(errors).count(),
            ),
            ShowKind::Errors => QueryOutput::Rows {
                columns: text_columns(&["Level", "Code", "Message"]),
                rows: self
                    .last_warnings
                    .iter()
                    .filter(errors)
                    .map(|w| {
                        vec![
                            Value::Text(w.level.to_owned()),
                            Value::Int(i32::from(w.code)),
                            Value::Text(w.message.clone()),
                        ]
                    })
                    .collect(),
            },
            _ => return None,
        })
    }

    pub(super) fn exec_show_extra(
        &self,
        kind: ShowKind,
        like: Option<&str>,
    ) -> Result<QueryOutput, SqlError> {
        const ROUTINE: &[&str] = &[
            "Db",
            "Name",
            "Type",
            "Definer",
            "Modified",
            "Created",
            "Security_type",
            "Comment",
            "character_set_client",
            "collation_connection",
            "Database Collation",
        ];
        let (names, rows): (&[&str], Vec<Vec<Value>>) = match kind {
            ShowKind::Engines => (
                &[
                    "Engine",
                    "Support",
                    "Comment",
                    "Transactions",
                    "XA",
                    "Savepoints",
                ],
                text_rows(&[&[
                    "RustSQL",
                    "DEFAULT",
                    "Supports transactions, row-level locking, and foreign keys",
                    "YES",
                    "NO",
                    "YES",
                ]]),
            ),
            ShowKind::Plugins => (
                &["Name", "Status", "Type", "Library", "License"],
                text_rows(&[
                    &["mysql_native_password", "ACTIVE", "AUTHENTICATION"],
                    &["caching_sha2_password", "ACTIVE", "AUTHENTICATION"],
                    &["RustSQL", "ACTIVE", "STORAGE ENGINE"],
                ])
                .into_iter()
                .map(|mut row| {
                    row.extend([Value::Null, Value::Text("GPL".to_owned())]);
                    row
                })
                .collect(),
            ),
            ShowKind::Privileges => (
                &["Privilege", "Context", "Comment"],
                text_rows(&[
                    &["Alter", "Tables", "To alter the table"],
                    &[
                        "Create",
                        "Databases,Tables,Indexes",
                        "To create new databases and tables",
                    ],
                    &["Delete", "Tables", "To delete existing rows"],
                    &[
                        "Drop",
                        "Databases,Tables",
                        "To drop databases, tables, and views",
                    ],
                    &["Index", "Tables", "To create or drop indexes"],
                    &["Insert", "Tables", "To insert data into tables"],
                    &["Select", "Tables", "To retrieve rows from table"],
                    &["Update", "Tables", "To update existing rows"],
                    &[
                        "Usage",
                        "Server Admin",
                        "No privileges - allow connect only",
                    ],
                ]),
            ),
            ShowKind::Triggers => (
                &[
                    "Trigger",
                    "Event",
                    "Table",
                    "Statement",
                    "Timing",
                    "Created",
                    "sql_mode",
                    "Definer",
                    "character_set_client",
                    "collation_connection",
                    "Database Collation",
                ],
                Vec::new(),
            ),
            ShowKind::Events => (
                &[
                    "Db",
                    "Name",
                    "Definer",
                    "Time zone",
                    "Type",
                    "Execute at",
                    "Interval value",
                    "Interval field",
                    "Starts",
                    "Ends",
                    "Status",
                    "Originator",
                    "character_set_client",
                    "collation_connection",
                    "Database Collation",
                ],
                Vec::new(),
            ),
            ShowKind::FunctionStatus | ShowKind::ProcedureStatus => (ROUTINE, Vec::new()),
            ShowKind::BinaryLogStatus => (
                &[
                    "File",
                    "Position",
                    "Binlog_Do_DB",
                    "Binlog_Ignore_DB",
                    "Executed_Gtid_Set",
                ],
                Vec::new(),
            ),
            ShowKind::BinaryLogs => {
                return Err(SqlError::new(
                    ErrorCategory::Unsupported,
                    1381,
                    "HY000",
                    "You are not using binary logging",
                    None,
                ));
            }
            ShowKind::OpenTables => (&["Database", "Table", "In_use", "Name_locked"], Vec::new()),
            // Answered before the diagnostics are cleared.
            ShowKind::Errors | ShowKind::CountErrors | ShowKind::CountWarnings => {
                (&["Level", "Code", "Message"], Vec::new())
            }
        };
        let rows = rows
            .into_iter()
            .filter(|row| match (like, row.first()) {
                (Some(pattern), Some(Value::Text(name))) => {
                    Collation::Utf8mb40900AiCi.like_match(name, pattern, Some('\\'))
                }
                _ => true,
            })
            .collect();
        Ok(QueryOutput::Rows {
            columns: text_columns(names),
            rows,
        })
    }

    /// Runs `show` and keeps the rows for which `filter` over its columns is true.
    pub(super) fn exec_show_where(
        &mut self,
        show: &Statement<'_>,
        filter: &Expr<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let QueryOutput::Rows { columns, rows } = self.execute_statement_inner(show, params)?
        else {
            return Err(SqlError::unsupported("SHOW ... WHERE", None));
        };
        let schema = TableSchema {
            name: String::new(),
            columns: columns
                .iter()
                .map(|c| ColumnDef {
                    name: c.name.clone(),
                    col_type: c.col_type,
                    temporal_fsp: 0,
                    not_null: false,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: if c.col_type.is_text_like() {
                        Collation::Utf8mb40900AiCi
                    } else {
                        Collation::Binary
                    },
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                })
                .collect(),
            pk_index: None,
            pk_columns: Vec::new(),
            indexes: Vec::new(),
            column_defaults: vec![None; columns.len()],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: Collation::Utf8mb40900AiCi,
        };
        let ctx = self.make_eval_ctx();
        let mut kept = Vec::new();
        for row in rows {
            if eval_single_table_where(filter, &schema, &row, ctx, params)? {
                kept.push(row);
            }
        }
        Ok(QueryOutput::Rows {
            columns,
            rows: kept,
        })
    }
}
