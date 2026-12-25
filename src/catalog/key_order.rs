//! The order that MySQL keeps the keys of a table in.

use super::{ColumnType, IndexDef, IndexKeyPart, TableSchema};

impl TableSchema {
    /// Positions in `indexes` in the order that MySQL lists them in: a primary key on prefixes of
    /// columns, then unique keys before others, among them those without `NULL`s first, then those
    /// on whole columns, then those that are not computed. Full-text keys come last.
    pub fn key_order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.indexes.len()).collect();
        order.sort_by_cached_key(|&i| self.key_rank(&self.indexes[i]));
        order
    }

    /// Puts the keys of a new table in their order. `CREATE TABLE` creates them so, and rows are
    /// checked for duplicates in the order that the keys were created in: a key that
    /// `ALTER TABLE` adds is checked last, wherever it is listed.
    pub fn sort_new_keys(&mut self) {
        let order = self.key_order();
        if order.is_sorted() {
            return;
        }
        let mut keys: Vec<Option<IndexDef>> = self.indexes.drain(..).map(Some).collect();
        self.indexes = order.iter().filter_map(|&i| keys[i].take()).collect();
    }

    /// The unique key that InnoDB stores the rows by if there is no primary key.
    pub fn clustering_key(&self) -> Option<usize> {
        if self.has_pk() {
            return None;
        }
        let first = self.key_order().into_iter().next()?;
        let plain = (true, false, false, false, false, false);
        let rank = self.key_rank(&self.indexes[first]);
        (self.indexes[first].is_primary() || rank == plain).then_some(first)
    }

    fn key_rank(&self, key: &IndexDef) -> (bool, bool, bool, bool, bool, bool) {
        let has = |test: &dyn Fn(&IndexKeyPart) -> bool| key.key_parts.iter().any(test);
        let is_nullable = |part: &IndexKeyPart| match part {
            IndexKeyPart::Column { col_idx, .. } => !self.columns[*col_idx].not_null,
            IndexKeyPart::Expr { .. } => key
                .referenced_col_indices(self)
                .iter()
                .any(|&col| !self.columns[col].not_null),
        };
        let is_partial = |part: &IndexKeyPart| match part {
            IndexKeyPart::Column {
                col_idx,
                prefix_len: Some(len),
            } => match self.columns[*col_idx].col_type {
                ColumnType::Char(whole)
                | ColumnType::Varchar(whole)
                | ColumnType::Binary(whole)
                | ColumnType::VarBinary(whole) => *len < whole,
                _ => true,
            },
            _ => false,
        };
        let is_computed = |part: &IndexKeyPart| match part {
            IndexKeyPart::Column { col_idx, .. } => self.columns[*col_idx].is_virtual(),
            IndexKeyPart::Expr { .. } => true,
        };
        (
            !key.is_primary(),
            key.is_fulltext(),
            !key.unique,
            key.unique && has(&is_nullable),
            key.unique && has(&is_partial),
            has(&is_computed),
        )
    }
}
