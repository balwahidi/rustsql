//! What a statement that breaks a foreign key is told.

use super::{ForeignKeyDef, OnDeleteAction, TableSchema, quote_ident};
use crate::error::SqlError;

impl ForeignKeyDef {
    /// 1452: a row of `child` has values that no row of the referenced table has.
    pub fn no_parent_error(&self, child_db: &str, child: &TableSchema) -> SqlError {
        SqlError::no_referenced_row(&self.describe(child_db, child))
    }

    /// 1451: rows of `child` refer to the row that would go or change.
    pub fn has_children_error(&self, child_db: &str, child: &TableSchema) -> SqlError {
        SqlError::row_is_referenced(&self.describe(child_db, child))
    }

    fn describe(&self, child_db: &str, child: &TableSchema) -> String {
        let list = |names: &mut dyn Iterator<Item = &str>| {
            let quoted: Vec<String> = names.map(quote_ident).collect();
            quoted.join(", ")
        };
        let columns = self.columns.iter().map(|&c| child.columns[c].name.as_str());
        let columns = list(&mut { columns });
        let ref_columns = list(&mut self.ref_columns.iter().map(String::as_str));
        let mut parent = quote_ident(&self.ref_table);
        if let Some(db) = &self.ref_db
            && db != child_db
        {
            parent = format!("{}.{parent}", quote_ident(db));
        }
        let mut text = format!(
            "{}.{}, CONSTRAINT {} FOREIGN KEY ({columns}) REFERENCES {parent} ({ref_columns})",
            quote_ident(child_db),
            quote_ident(&child.name),
            quote_ident(&self.name),
        );
        for (event, action) in [("DELETE", self.on_delete), ("UPDATE", self.on_update)] {
            if matches!(action, OnDeleteAction::Cascade | OnDeleteAction::SetNull) {
                text.push_str(&format!(" ON {event} {}", action.as_sql()));
            }
        }
        text
    }
}
