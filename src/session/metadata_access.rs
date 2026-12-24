//! What an account sees in the metadata of a table: only the columns on which it has a right, and
//! the text of a view only with `SHOW VIEW` and `SELECT` on it.

use super::*;

/// What an account may do with a table and with some of its columns.
pub(super) struct TableRights {
    on_table: Privilege,
    on_columns: Vec<(String, Privilege)>,
}

impl TableRights {
    fn new(store: &AccountStore, (user, host): (&str, &str), (db, table): (&str, &str)) -> Self {
        Self {
            on_table: store.privileges_on(user, host, Some(db), Some(table)),
            on_columns: store.column_privileges(user, host, db, table),
        }
    }

    /// The column `PRIVILEGES` of `INFORMATION_SCHEMA.COLUMNS`, or `None` if the account does not
    /// see the column.
    pub(super) fn of_column(&self, column: &str) -> Option<String> {
        const ALL: [(Privilege, &str); 4] = [
            (Privilege::SELECT, "select"),
            (Privilege::INSERT, "insert"),
            (Privilege::UPDATE, "update"),
            (Privilege::REFERENCES, "references"),
        ];
        let own = (self.on_columns.iter())
            .find(|(name, _)| name.eq_ignore_ascii_case(column))
            .map_or(Privilege::NONE, |(_, privs)| *privs);
        let held = self.on_table | own;
        if held.difference(Privilege::GRANT_OPTION).is_empty() {
            return None;
        }
        let names: Vec<&str> = (ALL.iter())
            .filter(|(privilege, _)| held.contains(*privilege))
            .map(|(_, name)| *name)
            .collect();
        Some(names.join(","))
    }

    fn may_show_view(&self) -> bool {
        (self.on_table).contains(Privilege::SELECT | Privilege::SHOW_VIEW)
    }
}

impl Session {
    /// The rights of the caller on `db.table`, or `None` if there are no accounts.
    pub(super) fn rights_on(&self, db: &str, table: &str) -> Option<TableRights> {
        let store = self.account_store.as_ref()?;
        let user = self.config.current_user.as_deref()?;
        Some(TableRights::new(
            store,
            (user, &self.config.current_host),
            (db, table),
        ))
    }
}

impl UserTableFilter<'_> {
    /// Leaves out of `INFORMATION_SCHEMA` what the account may not know about the tables and views
    /// that it sees.
    pub(super) fn hide_details(
        &self,
        mut tables: BTreeMap<String, Table>,
    ) -> BTreeMap<String, Table> {
        let (Some(store), Some(user)) = (self.account_store, self.user) else {
            return tables;
        };
        let account = (user, self.host);
        let everywhere = store.privileges_on(user, self.host, None, None);
        if everywhere.contains(Privilege::COLUMN | Privilege::SHOW_VIEW) {
            return tables;
        }
        let mut last: Option<(String, String, TableRights)> = None;
        let mut rewrite = |name: &str, change: &dyn Fn(&TableRights, &mut Vec<Value>) -> bool| {
            let Some(table) = tables.get_mut(name) else {
                return;
            };
            let mut kept = Table::new(table.schema.clone());
            for (_, mut row) in table.scan_all_keyed() {
                let (Value::Text(db), Value::Text(object)) = (&row[1], &row[2]) else {
                    continue;
                };
                let known = matches!(&last, Some((d, o, _)) if d == db && o == object);
                if !known {
                    let rights = TableRights::new(store, account, (db, object));
                    last = Some((db.clone(), object.clone(), rights));
                }
                let (_, _, rights) = last.as_ref().expect("just set");
                if change(rights, &mut row) {
                    kept.insert_row(row).expect("a row of the same table");
                }
            }
            *table = kept;
        };
        rewrite("COLUMNS", &|rights, row| {
            let Value::Text(column) = &row[3] else {
                return false;
            };
            match rights.of_column(column) {
                Some(privileges) => {
                    row[18] = Value::Text(privileges);
                    true
                }
                None => is_info_row(row),
            }
        });
        rewrite("VIEWS", &|rights, row| {
            if !rights.may_show_view() {
                row[3] = Value::Text(String::new());
            }
            true
        });
        tables
    }
}

/// The tables of `INFORMATION_SCHEMA` itself are open to everybody.
fn is_info_row(row: &[Value]) -> bool {
    matches!(&row[1], Value::Text(db) if is_reserved_database_name(db))
}
