//! `CHECK TABLE`, `OPTIMIZE TABLE`, `REPAIR TABLE` and `CHECKSUM TABLE`.

use super::*;
use crate::ast::{AlterOption, TableOp};

fn report(table: &str, op: &str, kind: &str, text: String) -> Vec<Value> {
    [table.to_owned(), op.to_owned(), kind.to_owned(), text]
        .into_iter()
        .map(Value::Text)
        .collect()
}

impl Session {
    pub(crate) fn exec_table_maintenance(
        &mut self,
        op: TableOp,
        tables: &[QualifiedTable<'_>],
    ) -> Result<QueryOutput, SqlError> {
        // All of these but `CHECKSUM TABLE` commit, as in MySQL.
        if self.active_tx.is_some() && op != TableOp::Checksum {
            self.commit_active_tx()?;
        }
        let mut rows = Vec::new();
        for table in tables {
            let database = table
                .schema_name()
                .or(self.config.database.as_deref())
                .ok_or_else(|| SqlError::no_database_selected(Some(table.span())))?;
            let name = format!("{database}.{}", table.table_name());
            if op == TableOp::Checksum {
                let sum = self.table_checksum(table);
                if let Err(err) = &sum {
                    self.record_error_warning(err);
                }
                let sum = sum.map_or(Value::Null, |sum| Value::UInt(u64::from(sum)));
                rows.push(vec![Value::Text(name), sum]);
                continue;
            }
            let op_name = op.name();
            let outcome = match op {
                TableOp::Check => self.check_one_table(table),
                TableOp::Optimize => self.rebuild_and_analyze(table).map(|()| None),
                _ => self.lookup_table_schema(table, false).map(|_| None),
            };
            match outcome {
                Ok(None) if op == TableOp::Repair => rows.push(report(
                    &name,
                    op_name,
                    "note",
                    "The storage engine for the table doesn't support repair".to_owned(),
                )),
                Ok(problem) => {
                    if op == TableOp::Optimize {
                        rows.push(report(
                            &name,
                            op_name,
                            "note",
                            "Table does not support optimize, doing recreate + analyze instead"
                                .to_owned(),
                        ));
                    }
                    match problem {
                        None => rows.push(report(&name, op_name, "status", "OK".to_owned())),
                        Some(problem) => {
                            rows.push(report(&name, op_name, "Error", problem));
                            rows.push(report(&name, op_name, "error", "Corrupt".to_owned()));
                        }
                    }
                }
                Err(err) if err.errno == 1317 => return Err(err),
                Err(err) => {
                    let message = if err.errno == 1146 {
                        format!("Table '{name}' doesn't exist")
                    } else {
                        err.message
                    };
                    rows.push(report(&name, op_name, "Error", message));
                    rows.push(report(
                        &name,
                        op_name,
                        "status",
                        "Operation failed".to_owned(),
                    ));
                }
            }
        }
        let columns = if op == TableOp::Checksum {
            checksum_columns()
        } else {
            analyze_columns()
        };
        Ok(QueryOutput::Rows { columns, rows })
    }

    /// Writes the table and its indexes again, then samples its statistics.
    fn rebuild_and_analyze(&mut self, table: &QualifiedTable<'_>) -> Result<(), SqlError> {
        self.lookup_table_schema(table, false)?;
        let warnings = std::mem::take(&mut self.last_warnings);
        let owned = QualifiedTable {
            schema: table.schema.clone(),
            table: table.table.clone(),
        };
        let rebuilt = self.exec_alter_table_stmt(&AlterTableStmt {
            table: owned,
            actions: vec![AlterTableAction::Option(AlterOption::Rebuild)],
            warnings: Vec::new(),
        });
        self.last_info = None;
        self.last_warnings = warnings;
        rebuilt?;
        self.exec_analyze_table(std::slice::from_ref(table))?;
        Ok(())
    }

    fn check_one_table(&mut self, table: &QualifiedTable<'_>) -> Result<Option<String>, SqlError> {
        // A view is checked by reading its definition.
        let session_db = self.config.database.clone();
        if self
            .with_catalog(|cat| check_target_not_view(cat, table, session_db.as_deref()))
            .is_err()
        {
            return Ok(None);
        }
        let cancel_flag = self.cancel_flag.clone();
        let is_stopped = || {
            (cancel_flag.as_deref())
                .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        };
        // DDL on the table waits, as in MySQL. It is found only once this is so.
        let mut _definition = None;
        if let CatalogBackend::Shared(sc) = &self.catalog {
            let target = DdlTargets::Tables {
                tables: vec![(table.schema_name(), table.table_name())],
                with_children: false,
            };
            let names = target.lock_names(&sc.lock(), session_db.as_deref());
            let mut locks = TxMetadataLocks::new(Arc::clone(sc.metadata_locks()));
            let interrupted = waits::definition_wait(sc, &self.config, self.cancel_flag.as_deref());
            locks.lock(self.config.lock_owner, &names, &interrupted)?;
            _definition = Some(locks);
        }
        let (_, key, _) = self.lookup_table_schema(table, false)?;
        let problem = |cat: &mut Catalog| match cat.persistent_store_mut() {
            Some(store) => match store.check_table_until(&key, &is_stopped) {
                Err(_) if is_stopped() => Err(SqlError::query_interrupted()),
                Err(err) => Ok(Some(err.to_string())),
                Ok(problem) => Ok(problem),
            },
            // Rows and indexes in memory are only changed together.
            None => Ok(None),
        };
        match &mut self.catalog {
            CatalogBackend::Owned(cat) => problem(cat),
            // Others go on reading and writing: the check reads the committed pages of one
            // moment, as a `SELECT` does.
            CatalogBackend::Shared(sc) => match sc.open_frozen_pages() {
                Some(mut pages) => problem(&mut pages),
                None => Ok(None),
            },
        }
    }

    /// A CRC-32 of the rows in key order. MySQL's value depends on InnoDB's row format.
    fn table_checksum(&mut self, table: &QualifiedTable<'_>) -> Result<u32, SqlError> {
        let owned = QualifiedTable {
            schema: table.schema.clone(),
            table: table.table.clone(),
        };
        let select = format!("SELECT * FROM {}", quoted_table(&owned));
        let warnings = std::mem::take(&mut self.last_warnings);
        let output = self.execute_one(&select);
        self.last_warnings = warnings;
        let QueryOutput::Rows { rows, .. } = output? else {
            return Ok(0);
        };
        let mut sum = 0u32;
        for row in &rows {
            // The sum does not depend on the order of the rows.
            sum = sum.wrapping_add(crc32fast::hash(&crate::storage::format::encode_row(row)));
        }
        Ok(sum)
    }
}

fn quoted_table(table: &QualifiedTable<'_>) -> String {
    let quote = |name: &str| format!("`{}`", name.replace('`', "``"));
    match table.schema_name() {
        Some(database) => format!("{}.{}", quote(database), quote(table.table_name())),
        None => quote(table.table_name()),
    }
}

fn checksum_columns() -> Vec<ColumnMeta> {
    vec![
        ColumnMeta::new("Table", "", ColumnType::Varchar(256), true, false),
        ColumnMeta::new("Checksum", "", ColumnType::BigInt, false, false),
    ]
}
