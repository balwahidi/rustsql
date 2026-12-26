//! Which of the rows that a `DELETE` matched are gone when it comes to them.

use std::collections::BTreeMap;

use super::own_references::Key;
use super::*;

/// A foreign key that deletes the rows that refer to a deleted one.
struct CascadingKey<'a> {
    /// Positions in `Cascades::tables`.
    parent: usize,
    child: usize,
    fk: &'a ForeignKeyDef,
    parent_cols: Vec<usize>,
}

struct CascadeTable<'a> {
    key: &'a str,
    schema: &'a TableSchema,
    rows: Vec<Vec<Value>>,
}

/// The rows that a `DELETE` removes and how they lead to each other.
pub(super) struct Cascades<'a> {
    tables: Vec<CascadeTable<'a>>,
    keys: Vec<CascadingKey<'a>>,
    /// The matched rows as table and row, in the order of the statement.
    matched: Vec<(usize, usize)>,
}

impl<'a> Cascades<'a> {
    /// `refers(child, fk, parent)` tells whether `fk` of the table `child` is on the table
    /// `parent`. `None` if no matched row can lead to another.
    pub(super) fn new(
        schemas: &[(&'a str, &'a TableSchema)],
        refers: impl Fn(&str, &ForeignKeyDef, &str) -> bool,
        matched: &[(String, Vec<KeyedRow>)],
    ) -> Option<Self> {
        if matched.iter().map(|(_, rows)| rows.len()).sum::<usize>() < 2 {
            return None;
        }
        let mut tables: Vec<CascadeTable<'a>> = Vec::new();
        for (name, _) in matched {
            let &(key, schema) = schemas.iter().find(|(key, _)| key == name)?;
            let rows = Vec::new();
            tables.push(CascadeTable { key, schema, rows });
        }
        let mut keys: Vec<CascadingKey<'a>> = Vec::new();
        let mut parent = 0;
        while let Some(&CascadeTable { key, schema, .. }) = tables.get(parent) {
            for &(child_key, child_schema) in schemas {
                for fk in &child_schema.foreign_keys {
                    if fk.on_delete != OnDeleteAction::Cascade || !refers(child_key, fk, key) {
                        continue;
                    }
                    let Some(parent_cols) = resolve_fk_ref_indices(schema, &fk.ref_columns) else {
                        continue;
                    };
                    let child = tables.iter().position(|table| table.key == child_key);
                    let child = child.unwrap_or_else(|| {
                        tables.push(CascadeTable {
                            key: child_key,
                            schema: child_schema,
                            rows: Vec::new(),
                        });
                        tables.len() - 1
                    });
                    keys.push(CascadingKey {
                        parent,
                        child,
                        fk,
                        parent_cols,
                    });
                }
            }
            parent += 1;
        }
        if keys.iter().all(|key| key.child >= matched.len()) {
            return None;
        }
        let mut cascades = Self {
            tables,
            keys,
            matched: Vec::new(),
        };
        for (at, (name, rows)) in matched.iter().enumerate() {
            cascades
                .matched
                .extend((0..rows.len()).map(|row| (at, row)));
            cascades.add(name, rows);
        }
        Some(cascades)
    }

    /// The statement deletes `rows`.
    pub(super) fn add(&mut self, table: &str, rows: &[KeyedRow]) {
        if let Some(table) = self.tables.iter_mut().find(|known| known.key == table) {
            table.rows.extend(rows.iter().map(|(_, row)| row.clone()));
        }
    }

    /// How many matched rows the delete of an earlier one has removed. MySQL does not count
    /// these.
    pub(super) fn count_gone(&self) -> u64 {
        let children: Vec<BTreeMap<Key, Vec<usize>>> = (self.keys.iter())
            .map(|key| {
                let CascadeTable { schema, rows, .. } = &self.tables[key.child];
                let parents = &self.tables[key.parent].schema.columns;
                let mut children: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
                for (at, row) in rows.iter().enumerate() {
                    let child = (&schema.columns[..], &key.fk.columns[..]);
                    if let Some(parent) =
                        fk_values::child_key(row, child, (parents, &key.parent_cols))
                    {
                        children.entry(parent).or_default().push(at);
                    }
                }
                children
            })
            .collect();
        let mut is_gone: Vec<Vec<bool>> = (self.tables.iter())
            .map(|table| vec![false; table.rows.len()])
            .collect();
        let mut count = 0;
        for &(table, at) in &self.matched {
            if std::mem::replace(&mut is_gone[table][at], true) {
                count += 1;
                continue;
            }
            let mut open = vec![(table, at)];
            while let Some((parent, at)) = open.pop() {
                let CascadeTable { schema, rows, .. } = &self.tables[parent];
                for (key, children) in self.keys.iter().zip(&children) {
                    if key.parent != parent {
                        continue;
                    }
                    let found = extract_fk_tuple_key(&rows[at], &key.parent_cols, &schema.columns)
                        .and_then(|key| children.get(&key));
                    for &child in found.into_iter().flatten() {
                        if !std::mem::replace(&mut is_gone[key.child][child], true) {
                            open.push((key.child, child));
                        }
                    }
                }
            }
        }
        count
    }
}
