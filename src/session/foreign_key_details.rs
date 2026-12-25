//! The message of a broken foreign key names two tables. As in MySQL, an account that has no
//! privilege on them is only told that a key is broken.

use super::*;

/// A database and a table in it.
type TableName = (String, String);

impl Session {
    pub(super) fn without_unseen_keys(&self, mut err: SqlError) -> SqlError {
        self.hide_unseen_keys(std::iter::once((err.errno, &mut err.message)));
        err
    }

    /// Cuts the key out of each 1451 or 1452 among `messages` if it may not be shown.
    pub(super) fn hide_unseen_keys<'m>(
        &self,
        messages: impl Iterator<Item = (u16, &'m mut String)>,
    ) {
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return;
        };
        let host = self.config.current_host.as_str();
        let is_seen =
            |(db, table): &TableName| store.has_any_table_privilege(user, host, db, table);
        let mut known: HashMap<String, bool> = HashMap::new();
        for (code, message) in messages {
            if !matches!(code, 1451 | 1452) {
                continue;
            }
            let Some(details) = message.find(" (") else {
                continue;
            };
            let is_seen = *known
                .entry(message[details..].to_owned())
                .or_insert_with_key(|key| {
                    tables_of_key(&key[2..]).is_some_and(|tables| {
                        tables.iter().all(is_seen)
                            && self.tables_beside(code, &tables).iter().all(is_seen)
                    })
                });
            if !is_seen {
                message.truncate(details);
            }
        }
    }

    /// The tables of the other keys that the changed table has on parents, for a missing parent,
    /// or that others have on it. MySQL looks at the privileges on all of them.
    fn tables_beside(&self, code: u16, [child, parent]: &[TableName; 2]) -> Vec<TableName> {
        let is = |name: &TableName, db: &str, table: &str| {
            name.0.eq_ignore_ascii_case(db) && name.1.eq_ignore_ascii_case(table)
        };
        self.with_catalog(|cat| {
            let default_db = cat.effective_default_db();
            let mut found = Vec::new();
            let mut look_at = |key: &str, schema: &TableSchema| {
                let (db, _) = split_storage_table_key(key, default_db);
                for fk in &schema.foreign_keys {
                    let ref_db = fk.ref_db.as_deref().unwrap_or(db);
                    if code == 1451 && is(parent, ref_db, &fk.ref_table) {
                        found.push((db.to_owned(), schema.name.clone()));
                    } else if code == 1452 && is(child, db, &schema.name) {
                        found.push((ref_db.to_owned(), fk.ref_table.clone()));
                    }
                }
            };
            if let Some(store) = cat.persistent_store() {
                for key in store.table_names() {
                    if let Some(entry) = store.get_latest_entry(key) {
                        look_at(key, &entry.schema);
                    }
                }
            } else {
                for (key, table) in cat.in_memory_tables().into_iter().flatten() {
                    look_at(key, &table.schema);
                }
            }
            found
        })
    }
}

/// The database and name of the child table and of its parent in the text of a foreign key.
fn tables_of_key(text: &str) -> Option<[TableName; 2]> {
    let mut names = quoted_names(text)?.into_iter();
    let child = (names.next()?.1, names.next()?.1);
    let parent = names
        .find(|(before, _)| before.ends_with(") REFERENCES "))?
        .1;
    let parent = match names.next() {
        Some((before, table)) if before == "." => (parent, table),
        _ => (child.0.clone(), parent),
    };
    Some([child, parent])
}

/// Every name in backquotes, with the text before it.
fn quoted_names(text: &str) -> Option<Vec<(String, String)>> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        let before = rest[..start].to_owned();
        let mut name = String::new();
        rest = &rest[start + 1..];
        loop {
            let end = rest.find('`')?;
            name.push_str(&rest[..end]);
            rest = &rest[end + 1..];
            let Some(more) = rest.strip_prefix('`') else {
                break;
            };
            name.push('`');
            rest = more;
        }
        names.push((before, name));
    }
    Some(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tables_of_a_key_are_read_from_its_text() {
        let pair = |db: &str, table: &str| (db.to_owned(), table.to_owned());
        assert_eq!(
            tables_of_key("`d`.`c`, CONSTRAINT `f` FOREIGN KEY (`x`) REFERENCES `p` (`id`))"),
            Some([pair("d", "c"), pair("d", "p")])
        );
        assert_eq!(
            tables_of_key(
                "`d`.`a``) REFERENCES ``b`, CONSTRAINT `f` FOREIGN KEY (`x`, `y`) \
                 REFERENCES `e`.`p.q` (`id`, `n`) ON DELETE CASCADE)"
            ),
            Some([pair("d", "a`) REFERENCES `b"), pair("e", "p.q")])
        );
        assert_eq!(tables_of_key("something else"), None);
    }
}
