//! The longest comment that a table, a column and an index can have.

use super::*;
use crate::ast::AlterOption;

const TABLE_CHARS: usize = 2048;
const PART_CHARS: usize = 1024;

/// Cuts the comments of one statement, in the order in which MySQL reads them.
#[derive(Default)]
struct Cutter {
    too_long: Vec<(u16, String)>,
}

impl Cutter {
    fn cut(&mut self, comment: &mut String, errno: u16, what: &str, name: &str, max: usize) {
        if let Some((end, _)) = comment.char_indices().nth(max) {
            comment.truncate(end);
            self.too_long.push((
                errno,
                format!("Comment for {what} '{name}' is too long (max = {max})"),
            ));
        }
    }

    fn table(&mut self, comment: &mut String, name: &str) {
        self.cut(comment, 1628, "table", name, TABLE_CHARS);
    }

    fn column(&mut self, column: &mut ColumnDefAst<'_>) {
        let name = column.name.name.clone();
        self.cut(&mut column.comment, 1629, "field", &name, PART_CHARS);
    }

    fn index(&mut self, extra: &mut IndexExtra, name: &str) {
        self.cut(&mut extra.comment, 1688, "index", name, PART_CHARS);
    }

    fn create_table(&mut self, create: &mut CreateTableStmt<'_>) {
        let name = create.table.table_name().to_owned();
        self.table(&mut create.comment, &name);
        for column in &mut create.columns {
            self.column(column);
        }
        self.index(&mut create.primary_extra, "PRIMARY");
        for index in &mut create.table_indexes {
            let name = index_name(index.name.as_ref(), &index.key_parts);
            self.index(&mut index.extra, &name);
        }
    }

    fn alter_table(&mut self, alter: &mut AlterTableStmt<'_>, schema: &TableSchema) {
        for action in &mut alter.actions {
            if let AlterTableAction::Option(AlterOption::Comment(comment)) = action {
                self.table(comment, &schema.name);
            }
        }
        // A column that is not there is the error of another check.
        for action in &mut alter.actions {
            match action {
                AlterTableAction::AddColumn(column) => self.column(column),
                AlterTableAction::ModifyColumn(column)
                    if schema.find_column(&column.name.name).is_some() =>
                {
                    self.column(column);
                }
                AlterTableAction::ChangeColumn { old_name, new_col }
                    if schema.find_column(&old_name.name).is_some() =>
                {
                    self.column(new_col);
                }
                _ => {}
            }
        }
        for action in &mut alter.actions {
            match action {
                AlterTableAction::AddPrimaryKey { extra, .. } => self.index(extra, "PRIMARY"),
                AlterTableAction::AddIndex {
                    name,
                    key_parts,
                    extra,
                    ..
                } => {
                    let name = index_name(name.as_ref(), key_parts);
                    self.index(extra, &name);
                }
                _ => {}
            }
        }
    }
}

/// The name that an index has or gets.
fn index_name(name: Option<&Ident<'_>>, parts: &[IndexKeyPartAst<'_>]) -> String {
    match (name, parts.first()) {
        (Some(name), _) => name.name.to_string(),
        (None, Some(IndexKeyPartAst::Column { ident, .. })) => ident.name.to_string(),
        (None, _) => "functional_index".to_owned(),
    }
}

/// Whether a comment of the statement may be too long: characters take at least one byte.
fn may_be_too_long(stmt: &Statement<'_>) -> bool {
    let long = |comment: &str| comment.len() > PART_CHARS;
    match stmt {
        Statement::CreateTable(c) => {
            long(&c.comment)
                || c.columns.iter().any(|column| long(&column.comment))
                || long(&c.primary_extra.comment)
                || (c.table_indexes.iter()).any(|index| long(&index.extra.comment))
        }
        Statement::AlterTable(a) => a.actions.iter().any(|action| match action {
            AlterTableAction::Option(AlterOption::Comment(comment)) => long(comment),
            AlterTableAction::AddColumn(column)
            | AlterTableAction::ModifyColumn(column)
            | AlterTableAction::ChangeColumn {
                new_col: column, ..
            } => long(&column.comment),
            AlterTableAction::AddPrimaryKey { extra, .. }
            | AlterTableAction::AddIndex { extra, .. } => long(&extra.comment),
            _ => false,
        }),
        Statement::CreateIndex(c) => long(&c.extra.comment),
        _ => false,
    }
}

impl Session {
    /// The statement with its comments cut to the longest that MySQL keeps, if one was longer.
    /// Strict mode refuses it.
    pub(super) fn limit_comments<'a>(
        &mut self,
        stmt: &Statement<'a>,
    ) -> Result<Option<Statement<'a>>, SqlError> {
        if !may_be_too_long(stmt) {
            return Ok(None);
        }
        let mut cutter = Cutter::default();
        let mut stmt = stmt.clone();
        // Without the table, or with one that is there already, the statement ends another way.
        match &mut stmt {
            Statement::CreateTable(c) => {
                let taken = if c.temporary {
                    self.is_temporary(&c.table)
                } else {
                    self.lookup_stored_schema(&c.table, false).is_ok()
                };
                if taken {
                    return Ok(None);
                }
                cutter.create_table(c);
            }
            Statement::AlterTable(a) => match self.lookup_table_schema(&a.table, false) {
                Ok((_, _, schema)) => cutter.alter_table(a, &schema),
                Err(_) => return Ok(None),
            },
            Statement::CreateIndex(c) => {
                if self.lookup_table_schema(&c.table, false).is_err() {
                    return Ok(None);
                }
                cutter.index(&mut c.extra, &c.name.name);
            }
            _ => {}
        }
        if cutter.too_long.is_empty() {
            return Ok(None);
        }
        for (code, message) in cutter.too_long {
            if self.config.strict_mode {
                return Err(SqlError::new(
                    ErrorCategory::TypeError,
                    code,
                    "HY000",
                    message,
                    None,
                ));
            }
            self.last_warnings.push(WarningEntry {
                level: "Warning",
                code,
                message,
            });
        }
        Ok(Some(stmt))
    }
}
