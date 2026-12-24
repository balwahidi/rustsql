//! The names in a multi-table `UPDATE` or `DELETE`, for replacing a view by its table.

use std::collections::{HashMap, HashSet};

use super::QueryScope;
use crate::ast::Ident;
use crate::error::{Span, SqlError};

/// A column by its table's position in `FROM` and its name.
pub type NamedColumn = (usize, String);

impl QueryScope {
    /// For each table of `FROM`, where the statement names a column of it, as found by the
    /// validation.
    #[must_use]
    pub fn column_places(&self) -> HashMap<usize, HashSet<(usize, usize)>> {
        let mut places: HashMap<usize, HashSet<(usize, usize)>> = HashMap::new();
        if let Some(log) = &self.outer_ref_spans {
            for &(table, span) in log.borrow().iter() {
                places.entry(table).or_default().insert(span);
            }
        }
        places
    }

    /// The columns that `NATURAL` or `USING` of the join at `position` compares.
    #[must_use]
    pub fn compared_by_join(&self, position: usize) -> Option<Vec<(NamedColumn, NamedColumn)>> {
        let named = |&(table, column): &(usize, usize)| {
            (
                table,
                self.tables[table].schema.columns[column].name.clone(),
            )
        };
        let condition = self.using_conds.get(position)?.as_ref()?;
        condition
            .pairs
            .iter()
            .map(|pair| Some((named(pair.left_locs.first()?), named(&pair.right_loc))))
            .collect()
    }

    /// The table that `column` of a `SET` belongs to.
    pub fn table_of_assigned(
        &self,
        table: Option<&Ident<'_>>,
        column: &Ident<'_>,
    ) -> Result<usize, SqlError> {
        self.resolve_column(None, table, column, "field list")
            .map(|(table, ..)| table)
    }

    /// Whether an outer join can fill the table with `NULL`.
    #[must_use]
    pub fn is_nullable(&self, table: usize) -> bool {
        self.tables[table].nullable_from_join
    }

    pub(super) fn log_place(&self, table: usize, span: Span) {
        if let Some(log) = &self.outer_ref_spans {
            log.borrow_mut().push((table, (span.start, span.end)));
        }
    }
}
