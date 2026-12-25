//! `CREATE TABLE new LIKE old`.

use super::*;

/// The definition of `source` under the name `name`. Foreign keys are not copied.
pub(super) fn schema_like(source: &TableSchema, name: &str) -> TableSchema {
    let mut schema = source.clone();
    // Constraint names are unique in a database, so the copy gets generated ones.
    for (number, check) in schema.check_constraints.iter_mut().enumerate() {
        check.name = format!("{name}_chk_{}", number + 1);
    }
    name.clone_into(&mut schema.name);
    for index in &mut schema.indexes {
        index.root_page_id = 0;
    }
    schema.foreign_keys.clear();
    schema.sort_new_keys();
    schema
}
