//! What MySQL would do to the table for an `ALTER TABLE`: change its definition only, change it in
//! place or copy the rows. The rows of a copy count as affected, and `ALGORITHM` and `LOCK` refuse
//! what they do not allow.

use super::alter_statement::drops_clustered_key;
use super::*;
use crate::ast::{AlterAlgorithm, AlterLock, AlterOption};
use crate::catalog::{GeneratedStorage, legacy_max_bytes};
use crate::types::lob_max_bytes;

const TYPE_INSTANT: &str = "Need to rebuild the table to change column type";
const TYPE_INPLACE: &str = "Cannot change column type INPLACE";
const FOREIGN_KEY: &str = "Adding foreign keys needs foreign_key_checks=OFF";
const NO_PRIMARY_KEY: &str =
    "Dropping a primary key is not allowed without also adding a new primary key";
const NULL_VALUES: &str = "cannot silently convert NULL values, as required in this SQL_MODE";
const VIRTUAL_WITH_INDEX: &str = "ADD COLUMN col...VIRTUAL, ADD INDEX(col)";
const VIRTUAL_WITH_OTHERS: &str =
    "INPLACE ADD or DROP of virtual columns cannot be combined with other ALTER TABLE actions";
const FULLTEXT_LOCK: &str = "Fulltext index creation requires a lock";
const AUTO_INCREMENT_LOCK: &str = "Adding an auto-increment column requires a lock";
const COPY_LOCK: &str = "COPY algorithm requires a lock";

/// What the actions of a statement ask of the table.
#[derive(Default)]
pub(crate) struct Work {
    /// Something is asked for that is more than a new name.
    changes: bool,
    /// More than the definition changes.
    beyond_definition: bool,
    /// MySQL does not even ask the storage engine whether it can do this in place.
    only_copy: bool,
    column_type: bool,
    /// The engine cannot do it in place, and does not say why.
    unexplained: bool,
    foreign_key: bool,
    primary_key_goes: bool,
    null_values: bool,
    virtual_column: bool,
    /// Something that cannot go together with an added or dropped virtual column.
    not_with_virtual: bool,
    virtual_with_index: bool,
    fulltext: bool,
    auto_increment: bool,
}

/// The parts of a column that decide how its values are stored.
struct Shape<'a> {
    col_type: ColumnType,
    fsp: u8,
    /// The class of a `TEXT` or `BLOB`.
    class: Option<u8>,
    collation: Collation,
    legacy: Option<&'static str>,
    members: &'a [String],
    unsigned: bool,
    auto_increment: bool,
}

impl<'a> Shape<'a> {
    fn of(column: &'a ColumnDef) -> Self {
        let extra = column.extra.as_deref();
        Self {
            col_type: column.col_type,
            fsp: column.temporal_fsp,
            class: column.display_width,
            collation: column.collation,
            legacy: extra.and_then(|e| e.legacy_collation),
            members: &column.enum_values,
            unsigned: extra.is_some_and(|e| e.unsigned),
            auto_increment: column.auto_increment,
        }
    }

    /// What `MODIFY` or `CHANGE` makes of a column of `table`.
    fn new(column: &'a ColumnDefAst<'_>, table: &TableSchema) -> Self {
        let inherits = column.collation.is_none() && column.col_type.is_text_like();
        Self {
            col_type: column.col_type,
            fsp: column.temporal_fsp,
            class: column.display_width,
            collation: column.collation.unwrap_or(if inherits {
                table.default_collation
            } else {
                Collation::Binary
            }),
            legacy: if inherits {
                table.extra.as_ref().and_then(|e| e.charset)
            } else {
                column.legacy_collation
            },
            members: &column.enum_values,
            unsigned: column.unsigned_number,
            auto_increment: column.auto_increment,
        }
    }

    fn charset(&self) -> &'static str {
        match self.legacy {
            Some(collation) => collation.split('_').next().unwrap_or(collation),
            None if self.collation == Collation::Binary => "binary",
            None => "utf8mb4",
        }
    }

    /// The most bytes of a value, for a type with a declared length.
    fn bytes(&self) -> u32 {
        match self.col_type {
            ColumnType::Char(n) | ColumnType::Varchar(n) => {
                n.saturating_mul(self.legacy.map_or(4, legacy_max_bytes))
            }
            ColumnType::Binary(n) | ColumnType::VarBinary(n) => n,
            _ => 0,
        }
    }

    /// Whether strings of `self` are strings of `new` without another encoding.
    fn encodes_like(&self, new: &Self) -> bool {
        self.charset() == new.charset() || (self.charset(), new.charset()) == ("utf8mb3", "utf8mb4")
    }

    fn sorts_like(&self, new: &Self) -> bool {
        (self.collation, self.legacy) == (new.collation, new.legacy)
    }

    /// Whether the stored values, and the keys of a column that is `indexed`, stay as they are.
    fn stays(&self, new: &Self, indexed: bool) -> bool {
        use ColumnType as T;
        // Up to 255 bytes, a string has one byte for its length.
        let grows = || {
            let (old, new) = (self.bytes(), new.bytes());
            old <= new && (old <= 255) == (new <= 255)
        };
        let keeps_keys = || !indexed || self.sorts_like(new);
        if self.auto_increment != new.auto_increment {
            return false;
        }
        match (self.col_type, new.col_type) {
            (T::Varchar(_), T::Varchar(_)) => grows() && self.encodes_like(new) && keeps_keys(),
            (T::Varchar(_), T::VarBinary(_)) => grows() && !indexed,
            (T::VarBinary(_), T::VarBinary(_)) => grows(),
            (T::Char(a), T::Char(b)) => a == b && self.encodes_like(new) && keeps_keys(),
            (T::Text, T::Text) => self.class == new.class && self.encodes_like(new) && keeps_keys(),
            (T::Text, T::Blob) => {
                lob_max_bytes(T::Text, self.class) == lob_max_bytes(T::Blob, new.class) && !indexed
            }
            (T::Blob, T::Blob) => self.class == new.class,
            (T::Enum, T::Enum) => {
                new.members.starts_with(self.members)
                    && (self.members.len() <= 255) == (new.members.len() <= 255)
            }
            (T::Set, T::Set) => {
                let bytes = |members: usize| match members.div_ceil(8) {
                    n @ 0..=4 => n,
                    _ => 8,
                };
                new.members.starts_with(self.members)
                    && bytes(self.members.len()) == bytes(new.members.len())
            }
            (old, new_type) => {
                old == new_type && self.fsp == new.fsp && self.unsigned == new.unsigned
            }
        }
    }
}

/// Gives `column` what `new` says about how a column of `table` stores its values.
pub(super) fn store_as(column: &mut ColumnDef, new: &ColumnDefAst<'_>, table: &TableSchema) {
    let shape = Shape::new(new, table);
    column.col_type = new.col_type;
    column.temporal_fsp = new.temporal_fsp;
    column.enum_values.clone_from(&new.enum_values);
    column.collation = shape.collation;
    column.set_legacy_collation(shape.legacy);
}

/// Whether `new` stores or compares the values of `column` in another way.
pub(super) fn changes_values(
    column: &ColumnDef,
    new: &ColumnDefAst<'_>,
    table: &TableSchema,
) -> bool {
    !Shape::of(column).stays(&Shape::new(new, table), true)
}

pub(super) fn renames_foreign_key_column() -> SqlError {
    let reason = "Columns participating in a foreign key are renamed";
    refused("ALGORITHM=COPY", Some(reason), "ALGORITHM=INPLACE")
}

/// Whether MySQL copies the bytes of a `VARCHAR` as they are, which cuts them where the usual way
/// to store a string finds them too long.
pub(super) fn copies_varchar(from: &ColumnDef, to: &ColumnDef) -> bool {
    let is_varchar = |column: &ColumnDef| matches!(column.col_type, ColumnType::Varchar(_));
    let (old, new) = (Shape::of(from), Shape::of(to));
    is_varchar(from)
        && is_varchar(to)
        && old.sorts_like(&new)
        && (old.bytes() <= 255) == (new.bytes() <= 255)
}

fn has_enforced(new: &ColumnDefAst<'_>) -> bool {
    new.checks.iter().any(|check| check.enforced)
}

fn storage(generated: Option<GeneratedStorage>) -> (bool, bool) {
    (
        generated == Some(GeneratedStorage::Virtual),
        generated == Some(GeneratedStorage::Stored),
    )
}

impl Work {
    /// What `actions` ask, which are in the order in which the statement has them.
    pub(crate) fn of(
        schema: &TableSchema,
        actions: &[AlterTableAction<'_>],
        config: &SessionConfig,
    ) -> Result<Self, SqlError> {
        let mut work = Self::default();
        for (at, action) in actions.iter().enumerate() {
            match action {
                AlterTableAction::RenameTable(_)
                | AlterTableAction::DisableKeys
                | AlterTableAction::EnableKeys
                | AlterTableAction::CheckTable
                | AlterTableAction::Option(AlterOption::Algorithm(_) | AlterOption::Lock(_)) => {
                    continue;
                }
                AlterTableAction::AlterColumnDefault { .. }
                | AlterTableAction::SetColumnVisibility { .. }
                | AlterTableAction::RenameColumn { .. }
                | AlterTableAction::DropCheck { .. } => {}
                AlterTableAction::AddColumn(new) => {
                    work.add_column(new, schema, actions.get(at + 1));
                }
                AlterTableAction::DropColumn(name) => {
                    if let Some((index, column)) = schema.find_column(&name.name) {
                        work.virtual_column |= column.is_virtual();
                        // Together with it, its index goes or changes.
                        work.beyond_definition |= is_indexed(schema, index, actions);
                    }
                }
                AlterTableAction::ModifyColumn(new) => {
                    work.change_column(schema, &new.name, new, actions, config)?;
                }
                AlterTableAction::ChangeColumn { old_name, new_col } => {
                    work.change_column(schema, old_name, new_col, actions, config)?;
                }
                AlterTableAction::MoveColumn { name, after } => {
                    work.move_column(schema, name, after)
                }
                AlterTableAction::AddPrimaryKey { columns, .. } => {
                    work.in_place();
                    // Without strict mode, MySQL copies the rows to fill in for `NULL`.
                    work.null_values |= !config.strict_mode
                        && columns.iter().any(|part| {
                            let column = schema.find_column(&part.name.name);
                            column.is_some_and(|(_, c)| !c.not_null)
                        });
                }
                AlterTableAction::DropPrimaryKey(_) => work.beyond_definition = true,
                AlterTableAction::AddIndex {
                    key_parts, kind, ..
                } => {
                    work.beyond_definition = true;
                    if *kind == IndexKind::Fulltext {
                        work.fulltext = true;
                        work.not_with_virtual = true;
                    }
                    work.virtual_with_index |= key_parts.iter().any(|part| {
                        let name = match part {
                            IndexKeyPartAst::Expr { .. } => return true,
                            IndexKeyPartAst::Column { ident, .. } => &ident.name,
                        };
                        actions.iter().any(|a| {
                            matches!(a, AlterTableAction::AddColumn(c)
                                if c.name.name.eq_ignore_ascii_case(name) && is_virtual(c))
                        })
                    });
                }
                AlterTableAction::DropIndex(_)
                | AlterTableAction::RenameIndex { .. }
                | AlterTableAction::SetIndexVisibility { .. }
                | AlterTableAction::DropForeignKey(_) => work.beyond_definition = true,
                AlterTableAction::AddForeignKey(_) => {
                    work.in_place();
                    work.foreign_key |= config.foreign_key_checks;
                }
                AlterTableAction::AddCheck(check) => work.only_copy |= check.enforced,
                AlterTableAction::AlterCheck { name, enforced, .. } => {
                    work.only_copy |= *enforced
                        && schema
                            .find_check_constraint(&name.name)
                            .is_some_and(|(_, check)| !check.enforced);
                }
                AlterTableAction::Option(AlterOption::OrderBy(_)) => work.only_copy = true,
                AlterTableAction::Option(_) | AlterTableAction::SetDefaultCollation(..) => {
                    work.in_place();
                }
                AlterTableAction::NumberRows { .. } => work.in_place(),
                AlterTableAction::ConvertToCharset { collation, legacy } => {
                    work.in_place();
                    work.column_type |= schema.columns.iter().enumerate().any(|(index, column)| {
                        let old = Shape::of(column);
                        let new = Shape {
                            collation: *collation,
                            legacy: *legacy,
                            ..Shape::of(column)
                        };
                        column.col_type.is_text_like()
                            && old.charset() != "binary"
                            && !is_dropped(actions, &column.name)
                            && !old.stays(&new, is_indexed(schema, index, actions))
                    });
                }
            }
            work.changes = true;
        }
        if drops_clustered_key(schema, actions) {
            work.primary_key_goes = true;
            work.beyond_definition = true;
        }
        Ok(work)
    }

    /// Something that changes more than the definition and rules out a virtual column next to it.
    fn in_place(&mut self) {
        self.beyond_definition = true;
        self.not_with_virtual = true;
    }

    fn add_column(
        &mut self,
        new: &ColumnDefAst<'_>,
        schema: &TableSchema,
        next: Option<&AlterTableAction<'_>>,
    ) {
        self.only_copy |= has_enforced(new);
        self.unexplained |= new.default_expr.is_some();
        if new.unique || new.primary_key || new.auto_increment {
            self.beyond_definition = true;
        }
        self.auto_increment |= new.auto_increment;
        match new.generated.as_ref().map(|g| g.storage) {
            Some(GeneratedStorage::Stored) => self.unexplained = true,
            Some(GeneratedStorage::Virtual) => {
                self.virtual_column = true;
                // Only at the end can a virtual column be added without a copy.
                let last = schema.columns.last().map(|c| c.name.as_str());
                if let Some(AlterTableAction::MoveColumn { after, .. }) = next
                    && !after.as_ref().is_some_and(|after| {
                        last.is_some_and(|last| last.eq_ignore_ascii_case(&after.name))
                    })
                {
                    self.in_place();
                }
            }
            None => {}
        }
    }

    fn change_column(
        &mut self,
        schema: &TableSchema,
        old_name: &Ident<'_>,
        new: &ColumnDefAst<'_>,
        actions: &[AlterTableAction<'_>],
        config: &SessionConfig,
    ) -> Result<(), SqlError> {
        let Some((index, old)) = schema.find_column(&old_name.name) else {
            return Ok(());
        };
        self.only_copy |= has_enforced(new);
        let before = old.generated.as_ref().map(|g| g.storage);
        let after = new.generated.as_ref().map(|g| g.storage);
        let ((old_virtual, old_stored), (new_virtual, new_stored)) =
            (storage(before), storage(after));
        if old_virtual != new_virtual {
            return Err(SqlError::generated_col_unsupported(
                "Changing the STORED status",
                Some(new.name.span),
            ));
        }
        let (was, becomes) = (Shape::of(old), Shape::new(new, schema));
        let stays = was.stays(&becomes, is_indexed(schema, index, actions));
        if !stays {
            // A `CHECK` that reads the column has to be computed again.
            self.only_copy |= schema.check_constraints.iter().any(|check| {
                check.enforced && check_constraint_references_column(&check.expr_sql, &old.name)
            });
        }
        let other_expression = match (&old.generated, &new.generated) {
            (Some(old), Some(new)) => !same_expression(
                &old.expr_sql,
                &canonicalize_check_constraint_sql(
                    new.expr_sql.as_ref(),
                    config.no_backslash_escapes,
                ),
            ),
            _ => false,
        };
        if old_stored != new_stored || !stays && !new_virtual {
            self.column_type = true;
        } else if other_expression || !stays {
            self.unexplained = true;
        }
        let not_null = new.not_null || new.primary_key;
        if not_null && !old.not_null && !config.strict_mode {
            self.null_values = true;
        }
        let same = was.sorts_like(&becomes)
            && match (was.col_type, becomes.col_type) {
                (ColumnType::Enum, ColumnType::Enum) | (ColumnType::Set, ColumnType::Set) => true,
                (a, b) => a == b,
            };
        if !same || not_null != old.not_null && !schema.in_primary_key(index) || new.unique {
            self.in_place();
        }
        Ok(())
    }

    fn move_column(&mut self, schema: &TableSchema, name: &Ident<'_>, after: &Option<Ident<'_>>) {
        // An added column, or one that is there already.
        let Some((index, _)) = schema.find_column(&name.name) else {
            return;
        };
        let place = after
            .as_ref()
            .map(|after| schema.find_column(&after.name).map(|(i, _)| i));
        let stays = match place {
            None => index == 0,
            Some(None) => false,
            Some(Some(before)) => before + 1 == index,
        };
        if !stays {
            self.in_place();
        }
    }

    /// Whether the rows are copied, unless `ALGORITHM` or `LOCK` refuses what this work needs.
    pub(crate) fn check(&self, actions: &[AlterTableAction<'_>]) -> Result<bool, SqlError> {
        let mut algorithm = AlterAlgorithm::Default;
        let mut lock = AlterLock::Default;
        for action in actions {
            match action {
                AlterTableAction::Option(AlterOption::Algorithm(value)) => algorithm = *value,
                AlterTableAction::Option(AlterOption::Lock(value)) => lock = *value,
                _ => {}
            }
        }
        if algorithm == AlterAlgorithm::Instant && lock != AlterLock::Default {
            return Err(SqlError::new(
                ErrorCategory::Unsupported,
                1221,
                "HY000",
                "Incorrect usage of ALGORITHM=INSTANT and LOCK=NONE/SHARED/EXCLUSIVE",
                None,
            ));
        }
        if algorithm == AlterAlgorithm::Copy || self.only_copy {
            return match (algorithm, lock) {
                (AlterAlgorithm::Instant, _) => {
                    Err(refused("ALGORITHM=INSTANT", None, "ALGORITHM=COPY"))
                }
                (AlterAlgorithm::Inplace, _) => {
                    Err(refused("ALGORITHM=INPLACE", None, "ALGORITHM=COPY"))
                }
                (_, AlterLock::None) => Err(refused("LOCK=NONE", Some(COPY_LOCK), "LOCK=SHARED")),
                _ => Ok(true),
            };
        }
        if !self.changes {
            return match lock {
                AlterLock::None | AlterLock::Shared => {
                    Err(refused("LOCK=NONE/SHARED", None, "LOCK=EXCLUSIVE"))
                }
                _ => Ok(false),
            };
        }
        let reason = if self.column_type {
            Some(if algorithm == AlterAlgorithm::Instant {
                TYPE_INSTANT
            } else {
                TYPE_INPLACE
            })
        } else if self.unexplained {
            None
        } else if self.foreign_key {
            Some(FOREIGN_KEY)
        } else if self.primary_key_goes {
            Some(NO_PRIMARY_KEY)
        } else if self.null_values {
            Some(NULL_VALUES)
        } else if self.virtual_column && self.not_with_virtual {
            Some(VIRTUAL_WITH_OTHERS)
        } else {
            None
        };
        let copies = self.unexplained || reason.is_some();
        // What can be done in place, but not while others write.
        let reason = reason.or(if copies {
            None
        } else if self.virtual_with_index {
            Some(VIRTUAL_WITH_INDEX)
        } else if self.fulltext {
            Some(FULLTEXT_LOCK)
        } else if self.auto_increment {
            Some(AUTO_INCREMENT_LOCK)
        } else {
            None
        });
        let blocks = copies || reason.is_some();
        match algorithm {
            AlterAlgorithm::Instant if blocks || self.beyond_definition => {
                return Err(refused(
                    "ALGORITHM=INSTANT",
                    reason,
                    "ALGORITHM=COPY/INPLACE",
                ));
            }
            AlterAlgorithm::Inplace if copies => {
                return Err(refused("ALGORITHM=INPLACE", reason, "ALGORITHM=COPY"));
            }
            _ => {}
        }
        if lock == AlterLock::None && blocks {
            return Err(refused("LOCK=NONE", reason, "LOCK=SHARED"));
        }
        Ok(copies)
    }
}

impl Session {
    pub(super) fn create_index(
        &mut self,
        stmt: &CreateIndexStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let action = AlterTableAction::AddIndex {
            name: Some(stmt.name.clone()),
            key_parts: stmt.key_parts.clone(),
            kind: stmt.kind,
            unique: stmt.unique,
            span: stmt.name.span,
            extra: stmt.extra.clone(),
        };
        self.alter_index(&stmt.table, action, (stmt.algorithm, stmt.lock))
    }

    pub(super) fn drop_index(&mut self, stmt: &DropIndexStmt<'_>) -> Result<QueryOutput, SqlError> {
        let action = AlterTableAction::DropIndex(stmt.name.clone());
        self.alter_index(&stmt.table, action, (stmt.algorithm, stmt.lock))
    }

    /// `CREATE INDEX` and `DROP INDEX` are other ways to write an `ALTER TABLE`.
    fn alter_index(
        &mut self,
        table: &QualifiedTable<'_>,
        action: AlterTableAction<'_>,
        (algorithm, lock): (AlterAlgorithm, AlterLock),
    ) -> Result<QueryOutput, SqlError> {
        let mut actions = vec![action];
        if algorithm != AlterAlgorithm::Default {
            actions.push(AlterTableAction::Option(AlterOption::Algorithm(algorithm)));
        }
        if lock != AlterLock::Default {
            actions.push(AlterTableAction::Option(AlterOption::Lock(lock)));
        }
        self.exec_alter_table_stmt(&AlterTableStmt {
            table: table.clone(),
            actions,
            warnings: Vec::new(),
        })
    }
}

/// Whether two stored expressions differ in spaces, quotes and upper case at most.
fn same_expression(a: &str, b: &str) -> bool {
    use crate::lexer::TokenKind as T;
    let tokens = |sql| crate::lexer::Lexer::new(sql, true).tokenize();
    let same = |a: &T<'_>, b: &T<'_>| match (a, b) {
        (T::Word(a), T::Word(b)) => a.eq_ignore_ascii_case(b),
        (T::Word(a), T::QuotedIdent(b)) | (T::QuotedIdent(b), T::Word(a)) => {
            a.eq_ignore_ascii_case(b)
        }
        (T::QuotedIdent(a), T::QuotedIdent(b)) => a.eq_ignore_ascii_case(b),
        (a, b) => a == b,
    };
    match (tokens(a), tokens(b)) {
        (Ok(a), Ok(b)) => {
            a.len() == b.len() && a.iter().zip(&b).all(|(a, b)| same(&a.kind, &b.kind))
        }
        _ => a == b,
    }
}

fn is_virtual(column: &ColumnDefAst<'_>) -> bool {
    column
        .generated
        .as_ref()
        .is_some_and(|g| g.storage == GeneratedStorage::Virtual)
}

fn is_dropped(actions: &[AlterTableAction<'_>], column: &str) -> bool {
    actions.iter().any(|action| {
        matches!(action, AlterTableAction::DropColumn(name) if name.name.eq_ignore_ascii_case(column))
    })
}

/// Whether the column at `index` is in a key once the statement is done.
fn is_indexed(schema: &TableSchema, index: usize, actions: &[AlterTableAction<'_>]) -> bool {
    let name = &schema.columns[index].name;
    let goes = |key: &str| {
        actions.iter().any(|action| {
            matches!(action, AlterTableAction::DropIndex(dropped) if dropped.name.eq_ignore_ascii_case(key))
        })
    };
    let names = |part: &Ident<'_>| part.name.eq_ignore_ascii_case(name);
    schema.pk_cols().contains(&index)
        && !actions
            .iter()
            .any(|a| matches!(a, AlterTableAction::DropPrimaryKey(_)))
        || schema
            .indexes
            .iter()
            .any(|key| key.columns.contains(&index) && !goes(&key.name))
        || actions.iter().any(|action| match action {
            AlterTableAction::AddPrimaryKey { columns, .. } => {
                columns.iter().any(|part| names(&part.name))
            }
            AlterTableAction::AddIndex { key_parts, .. } => key_parts
                .iter()
                .any(|part| matches!(part, IndexKeyPartAst::Column { ident, .. } if names(ident))),
            _ => false,
        })
}

fn refused(asked: &str, reason: Option<&str>, instead: &str) -> SqlError {
    let (code, why) = match reason {
        Some(reason) => (1846, format!(". Reason: {reason}. Try {instead}.")),
        None => (1845, format!(" for this operation. Try {instead}.")),
    };
    SqlError::new(
        ErrorCategory::Unsupported,
        code,
        "0A000",
        format!("{asked} is not supported{why}"),
        None,
    )
}
