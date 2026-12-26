//! `LOAD DATA`: reads the rows of a file piece by piece and stores them as one statement.

use std::io::Read;

use super::*;
use crate::load_data::{LoadField, LoadReader};
use crate::memory::Charge;

/// So many rows, or so many bytes of them, are prepared at once.
const CHUNK_ROWS: usize = 10_000;
const CHUNK_BYTES: usize = 8 << 20;

/// Most warnings kept (`@@max_error_count`). The others are only counted.
pub(super) const MAX_WARNINGS: usize = 1024;

/// The rows of the file, with values for the columns that are inserted.
pub(super) struct FileRows<'a, 'sql> {
    stmt: &'a LoadDataStmt<'sql>,
    plan: &'a ValidatedLoadDataPlan,
    reader: LoadReader<'a>,
    fields: Vec<LoadField>,
    pub(super) now_utc_us: i64,
    /// The variables that the file sets, if `SET` is only evaluated together with triggers.
    late_vars: Option<Vec<String>>,
    /// Why the row after the last one is refused, which ends the file.
    pub(super) failure: Option<SqlError>,
    /// How many rows were read.
    lines: u64,
    is_read: bool,
    warnings: Vec<WarningEntry>,
    warning_count: u64,
}

pub(super) struct FileChunk {
    /// How many rows came before these.
    pub(super) rows_before: u64,
    pub(super) rows: Vec<Vec<Value>>,
    /// The values of `late_vars` for each row.
    vars: Vec<Vec<Value>>,
    memory: Charge,
}

/// The columns of a row, and its values of the variables that the file sets if they are kept.
type LoadedRow = (Vec<Value>, Option<Vec<Value>>);

/// What storing the rows, or a part of them, came to.
#[derive(Debug, Default)]
pub(super) struct LoadOutcome {
    pub(super) affected: u64,
    pub(super) warnings: u64,
    /// Rows that a `CHECK` rejected. MySQL does not count them.
    pub(super) unchecked: u64,
    pub(super) ids: InsertIds,
}

impl LoadOutcome {
    fn add(&mut self, outcome: &InsertOutcome) {
        if let QueryOutput::Exec { affected_rows, .. } = outcome.output {
            self.affected += affected_rows;
        }
        self.warnings += outcome.warnings.len() as u64;
        self.unchecked += outcome.warnings.iter().filter(|w| w.code == 3819).count() as u64;
        self.ids.first_auto_id = self.ids.first_auto_id.or(outcome.ids.first_auto_id);
    }
}

impl<'a, 'sql> FileRows<'a, 'sql> {
    fn warn(&mut self, code: u16, message: String) {
        self.warning_count += 1;
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(WarningEntry {
                level: "Warning",
                code,
                message,
            });
        }
    }

    /// Fails with `code` if the statement is strict, and warns otherwise.
    fn refuse(&mut self, strict: bool, code: u16, message: String) -> Result<(), SqlError> {
        if strict {
            let state = if code == 1366 { "HY000" } else { "01000" };
            return Err(SqlError::new(
                ErrorCategory::TypeError,
                code,
                state,
                message,
                None,
            ));
        }
        self.warn(code, message);
        Ok(())
    }

    pub(super) fn plan(&self) -> &'a ValidatedLoadDataPlan {
        self.plan
    }

    /// Reads the next rows. There are none after the last one, or after one with a `failure`.
    pub(super) fn next_chunk(&mut self, session: &Session) -> Result<FileChunk, SqlError> {
        let mut chunk = FileChunk {
            rows_before: self.lines,
            rows: Vec::new(),
            vars: Vec::new(),
            memory: crate::memory::charge(),
        };
        if self.failure.is_some() {
            return Ok(chunk);
        }
        let mut ctx = session.make_eval_ctx();
        ctx.dml_target_db = Some(&self.plan.target_db);
        ctx.now_utc_us = self.now_utc_us;
        let mut bytes = 0;
        while chunk.rows.len() < CHUNK_ROWS && bytes < CHUNK_BYTES {
            ctx.check_cancelled()?;
            let wanted = self.plan.target_slots.len();
            let Some(line) = self.reader.next_row(wanted, &mut self.fields)? else {
                self.is_read = true;
                break;
            };
            self.lines += 1;
            match self.row_of_line(session, ctx, line.has_more_fields) {
                Ok((row, vars)) => {
                    let row_bytes =
                        estimate_row_bytes(&row) + vars.as_deref().map_or(0, estimate_row_bytes);
                    chunk.memory.add(row_bytes)?;
                    bytes += row_bytes;
                    chunk.rows.push(row);
                    chunk.vars.extend(vars);
                }
                Err(error) => {
                    self.failure = Some(error);
                    break;
                }
            }
        }
        Ok(chunk)
    }

    /// The row in `fields`, and its values of `late_vars`.
    fn row_of_line(
        &mut self,
        session: &Session,
        ctx: EvalCtx<'_>,
        has_more_fields: bool,
    ) -> Result<LoadedRow, SqlError> {
        let (stmt, plan) = (self.stmt, self.plan);
        let strict = plan.insert_mode != InsertMode::Ignore && session.config.strict_mode;
        let row_num = self.lines as usize;
        for _ in self.fields.len()..plan.target_slots.len() {
            let message = format!("Row {row_num} doesn't contain data for all columns");
            self.refuse(strict, 1261, message)?;
        }
        if has_more_fields {
            let message = format!(
                "Row {row_num} was truncated; it contained more data than there were input columns"
            );
            self.refuse(strict, 1262, message)?;
        }
        let mut row = vec![Value::Null; plan.insert_col_indices.len()];
        if plan.set_slots.is_empty()
            && !(plan.target_slots.iter()).any(|slot| matches!(slot, LoadDataSlot::ColSlot(_)))
        {
            for idx in 0..row.len() {
                row[idx] =
                    resolve_load_insert_default_value(&plan.schema, idx, &row, row_num, ctx)?;
            }
        }
        for (i, slot) in plan.target_slots.iter().enumerate() {
            let field = (self.fields.get_mut(i)).map(|f| std::mem::replace(f, LoadField::Null));
            let col = match slot {
                LoadDataSlot::ColSlot(col_slot) => Some(plan.insert_col_indices[*col_slot]),
                LoadDataSlot::UserVar(_) => None,
                LoadDataSlot::Generated => continue,
            };
            let value = match (field, col) {
                (Some(LoadField::Null), _) | (None, None) => Value::Null,
                (Some(LoadField::Text(text)), _) => Value::Text(text),
                (Some(LoadField::Bytes(bytes)), _) => Value::Bytes(bytes.into_boxed_slice()),
                (Some(LoadField::Malformed(text)), Some(col)) => {
                    let name = &plan.schema.columns[col].name;
                    Value::Text(self.whole_characters(text, name, row_num, strict)?)
                }
                (Some(LoadField::Malformed(text)), None) => Value::Bytes(text.into_boxed_slice()),
                (None, Some(col)) if plan.schema.columns[col].default_expr().is_some() => {
                    Value::Null
                }
                (None, Some(col)) => {
                    resolve_load_insert_default_value(&plan.schema, col, &row, row_num, ctx)?
                }
            };
            match slot {
                LoadDataSlot::ColSlot(col_slot) => {
                    let col = &plan.schema.columns[plan.insert_col_indices[*col_slot]];
                    row[*col_slot] = load_field_for_column(value, col)?;
                }
                LoadDataSlot::UserVar(name) => ctx.set_user_var(name, value, None)?,
                LoadDataSlot::Generated => {}
            }
        }
        let Some(names) = &self.late_vars else {
            apply_load_assignments(stmt, plan, &mut row, row_num, ctx)?;
            return Ok((row, None));
        };
        let vars = session.user_vars.borrow();
        let value = |name: &String| vars.get(name).cloned().unwrap_or(Value::Null);
        Ok((row, Some(names.iter().map(value).collect())))
    }

    /// The part of `text` before a character that is not whole.
    fn whole_characters(
        &mut self,
        text: Vec<u8>,
        column: &str,
        row_num: usize,
        strict: bool,
    ) -> Result<String, SqlError> {
        let valid = std::str::from_utf8(&text).map_or_else(|e| e.valid_up_to(), str::len);
        let mut shown: String = (text[valid..].iter().take(6))
            .map(|&b| match b {
                b' '..=b'~' => char::from(b).to_string(),
                _ => format!("\\x{b:02X}"),
            })
            .collect();
        if text.len() - valid > 6 {
            shown.push_str("...");
        }
        self.refuse(
            strict,
            1366,
            format!("Incorrect string value: '{shown}' for column '{column}' at row {row_num}"),
        )?;
        Ok(String::from_utf8_lossy(&text[..valid]).into_owned())
    }
}

/// Fails if a trigger was created since `LOAD DATA` found that `insert` fires none. The file is not
/// read again.
pub(super) fn check_no_new_trigger(
    sc: &SharedCatalog,
    cache: &mut SessionSchemaCache,
    insert: &InsertStmt<'_>,
    config: &SessionConfig,
) -> Result<(), SqlError> {
    let fires = |triggers: &TableTriggers| {
        triggers.has_insert() || insert.mode == InsertMode::Replace && triggers.has_delete()
    };
    match cache.get_or_load(sc, &insert.table, config) {
        Ok(meta) if fires(&meta.triggers) => Err(SqlError::table_definition_changed()),
        _ => Ok(()),
    }
}

impl Session {
    /// Loads the rows that `source` contains.
    pub(super) fn execute_load(
        &mut self,
        stmt: &LoadDataStmt<'_>,
        source: &mut dyn Read,
        plan: &ValidatedLoadDataPlan,
    ) -> Result<QueryOutput, SqlError> {
        let fires_triggers = match self.load_target_with_triggers(stmt)? {
            Some(target) => {
                target.triggers.has_insert()
                    || (plan.insert_mode == InsertMode::Replace && target.triggers.has_delete())
            }
            None => false,
        };
        // `LOCAL` without `REPLACE` is the same as `IGNORE`.
        if plan.insert_mode == InsertMode::Ignore {
            self.config.functions.ignore_errors();
        }
        // User variables keep what they were given, also if the statement fails.
        self.load_rows(stmt, source, plan, fires_triggers)
    }

    fn load_target_with_triggers(
        &mut self,
        stmt: &LoadDataStmt<'_>,
    ) -> Result<Option<ResolvedDmlTriggerTarget>, SqlError> {
        if self.is_temporary(&stmt.table) {
            return Ok(None);
        }
        let target = self.resolve_dml_target_and_triggers(&stmt.table)?;
        if let Some(target) = &target {
            self.check_trigger_table_not_active(
                &target.db,
                &target.schema.name,
                Some(stmt.table.span()),
            )?;
        }
        Ok(target)
    }

    fn load_rows(
        &mut self,
        stmt: &LoadDataStmt<'_>,
        source: &mut dyn Read,
        plan: &ValidatedLoadDataPlan,
        fires_triggers: bool,
    ) -> Result<QueryOutput, SqlError> {
        let cancel_flag = self.cancel_flag.clone();
        let vars = plan.target_slots.iter().filter_map(|slot| match slot {
            LoadDataSlot::UserVar(name) => Some(name.clone()),
            LoadDataSlot::ColSlot(_) | LoadDataSlot::Generated => None,
        });
        let late_vars = Some(vars.collect::<Vec<_>>())
            .filter(|vars| fires_triggers && !(vars.is_empty() && plan.set_slots.is_empty()));
        let mut file = FileRows {
            stmt,
            plan,
            reader: LoadReader::new(source, &plan.parse_opts, cancel_flag.as_deref()),
            fields: Vec::new(),
            now_utc_us: self.config.now_us(),
            late_vars,
            failure: None,
            lines: 0,
            is_read: false,
            warnings: Vec::new(),
            warning_count: 0,
        };
        file.reader
            .skip_lines(plan.parse_opts.ignore_lines, plan.target_slots.len())?;
        let first = file.next_chunk(self)?;
        if first.rows.is_empty()
            && let Some(error) = file.failure.take()
        {
            return Err(error);
        }
        let column = |&idx: &usize| Ident {
            name: Cow::Owned(plan.schema.columns[idx].name.clone()),
            quoted: false,
            span: stmt.table.span(),
        };
        let insert = InsertStmt {
            row_columns: Vec::new(),
            delayed: false,
            mode: plan.insert_mode,
            table: stmt.table.clone(),
            columns: plan.insert_col_indices.iter().map(column).collect(),
            source: InsertSource::Values(Vec::new()),
            row_alias: None,
            on_duplicate: Vec::new(),
        };

        let outcome = if first.rows.is_empty() {
            LoadOutcome::default()
        } else if file.is_read && file.failure.is_none() {
            let mut outcome = LoadOutcome::default();
            outcome.add(&self.store_chunk(&insert, &file, first, fires_triggers)?);
            outcome
        } else if !fires_triggers && self.can_load_sorted(&insert, plan) {
            self.load_sorted(&insert, &mut file, first)?
        } else {
            let names = [
                (Some(plan.target_db.as_str()), plan.schema.name.as_str()),
                (stmt.table.schema_name(), stmt.table.table_name()),
            ];
            self.run_in_trigger_atomic_boundary(&names, &[], |session| {
                if !fires_triggers && let CatalogBackend::Shared(sc) = &session.catalog {
                    let cache = &mut session.schema_cache;
                    check_no_new_trigger(sc, cache, &insert, &session.config)?;
                }
                let mut outcome = LoadOutcome::default();
                let mut chunk = first;
                while !chunk.rows.is_empty() {
                    outcome.add(&session.store_chunk(&insert, &file, chunk, fires_triggers)?);
                    session.last_warnings.truncate(MAX_WARNINGS);
                    chunk = file.next_chunk(session)?;
                }
                file.failure.take().map_or(Ok(outcome), Err)
            })?
        };

        let (made, last_value, has_changed) = (self.config.functions)
            .auto_values(|auto| (auto.first_written, auto.last_value, auto.has_changed));
        if let Some(id) = made {
            self.last_insert_id = id;
        }
        self.last_ok_insert_id = made.unwrap_or(last_value * u64::from(has_changed));
        let records = file.lines - outcome.unchecked;
        let (deleted, skipped) = match plan.insert_mode {
            InsertMode::Replace => (outcome.affected.saturating_sub(records), 0),
            InsertMode::Ignore => (0, records.saturating_sub(outcome.affected)),
            InsertMode::Normal => (0, 0),
        };
        self.last_info = Some(format!(
            "Records: {records}  Deleted: {deleted}  Skipped: {skipped}  Warnings: {}",
            file.warning_count + outcome.warnings
        ));
        self.last_warnings.extend(file.warnings);
        self.last_warnings.truncate(MAX_WARNINGS);
        Ok(QueryOutput::Exec {
            matched_rows: outcome.affected,
            changed_rows: outcome.affected,
            affected_rows: outcome.affected,
        })
    }

    /// Stores rows as an `INSERT` does.
    fn store_chunk(
        &mut self,
        insert: &InsertStmt<'_>,
        file: &FileRows<'_, '_>,
        chunk: FileChunk,
        fires_triggers: bool,
    ) -> Result<InsertOutcome, SqlError> {
        self.config.functions.set_rows_before(chunk.rows_before);
        let rows = Some((insert.columns.len(), chunk.rows));
        let target = if fires_triggers {
            self.load_target_with_triggers(file.stmt)?
        } else {
            None
        };
        let Some(target) = target else {
            return self.exec_insert_outcome_inner(insert, &[], rows, true);
        };
        let input = file.late_vars.as_ref().map(|names| LoadTriggerInput {
            stmt: file.stmt,
            plan: file.plan,
            now_utc_us: file.now_utc_us,
            names: names.clone(),
            rows: chunk.vars,
        });
        self.exec_insert_with_triggers(insert, &[], rows, input, target)
    }
}
