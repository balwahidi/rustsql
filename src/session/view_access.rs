//! What the caller needs to read a `SQL SECURITY INVOKER` view, and to see what a view is made of.
//! Other views read their tables with the rights of the server's administrator.

use super::*;

/// Databases with the names of tables or views in them.
type Names = Vec<(String, String)>;

impl Session {
    /// Refuses a view that reads its tables with the caller's rights if the caller may not read
    /// one of them. Views of the same kind inside it count too; a view with the rights of its
    /// definer ends the search. Any other table or view is fine.
    pub(super) fn check_invoker_view(&self, db: &str, name: &str) -> Result<(), SqlError> {
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return Ok(());
        };
        if !self.has_invoker_views() {
            return Ok(());
        }
        let invalid = || SqlError::view_invalid(&format!("{db}.{name}"), None);
        // The accounts are asked after the catalog lock is released.
        let (_, needed) = self.objects_of_view(db, name, |view| view.invoker)?;
        let host = self.config.current_host.as_str();
        for (db, table) in &needed {
            let allowed = is_info_schema_name(Some(db))
                || if is_performance_schema_name(Some(db)) {
                    self.caller_is_super_or_admin()
                } else {
                    store.has_privilege(user, host, Some(db), Some(table), Privilege::SELECT)
                };
            if !allowed {
                return Err(invalid());
            }
        }
        Ok(())
    }

    /// The view `db.name`, the views inside it, and all that these read. It looks into the views
    /// that `enter` accepts. Nothing if `db.name` is not such a view.
    fn objects_of_view(
        &self,
        db: &str,
        name: &str,
        enter: impl Fn(&ViewDef) -> bool,
    ) -> Result<(Names, Names), SqlError> {
        let invalid = || SqlError::view_invalid(&format!("{db}.{name}"), None);
        let mut views = Names::new();
        let mut read = Names::new();
        self.with_catalog(|cat| {
            let mut seen = HashSet::new();
            let mut open = vec![(db.to_owned(), name.to_owned())];
            while let Some((db, name)) = open.pop() {
                let Some(view) = cat.get_view_in_db(&db, &name).filter(|view| enter(view)) else {
                    continue;
                };
                if !seen.insert((db.clone(), name.clone())) {
                    continue;
                }
                views.push((db.clone(), name));
                let config = SessionConfig {
                    no_backslash_escapes: false,
                    database: Some(db.clone()),
                    ..self.config.clone()
                };
                let (body, _) =
                    parse_view_body(&view.definition_sql, &config).map_err(|_| invalid())?;
                let mut refs = Vec::new();
                collect_query_table_refs(&body, &mut refs);
                for (schema, table) in refs {
                    let object = (schema.unwrap_or(&db).to_owned(), table.to_owned());
                    read.push(object.clone());
                    open.push(object);
                }
            }
            Ok::<_, SqlError>(())
        })?;
        Ok((views, read))
    }

    /// `SHOW CREATE VIEW` needs `SELECT` and `SHOW VIEW`; `SHOW CREATE TABLE` of a view only the
    /// latter.
    pub(super) fn check_show_view(
        &self,
        db: &str,
        name: &str,
        select_too: bool,
    ) -> Result<(), SqlError> {
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return Ok(());
        };
        let host = self.config.current_host.as_str();
        let check = |needed, command| {
            store.check_privilege(user, host, Some(db), Some(name), needed, command)
        };
        if select_too {
            check(Privilege::SELECT, "SELECT")?;
        }
        // Whoever may read it is told that there is no such view.
        if self.lookup_view_def_in_db(db, name).is_some() {
            check(Privilege::SHOW_VIEW, "SHOW VIEW")?;
        }
        Ok(())
    }

    /// `EXPLAIN` tells what the views in a query are made of. So it needs `SHOW VIEW` on each of
    /// them and on the views inside, and `SELECT` on everything that they read.
    pub(super) fn check_explain_views(
        &self,
        refs: &[(Option<&str>, &str)],
    ) -> Result<(), SqlError> {
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return Ok(());
        };
        let host = self.config.current_host.as_str();
        for &(schema, name) in refs {
            let Some(db) = schema.or(self.config.database.as_deref()) else {
                continue;
            };
            if is_reserved_database_name(db) {
                continue;
            }
            let (views, read) = self.objects_of_view(db, name, |_| true)?;
            let may_show = views.iter().all(|(db, view)| {
                let needed = Privilege::SELECT | Privilege::SHOW_VIEW;
                (store.privileges_on(user, host, Some(db), Some(view))).contains(needed)
            });
            let may_read = read.iter().all(|(db, table)| {
                is_reserved_database_name(db)
                    || (store.privileges_on(user, host, Some(db), Some(table)))
                        .contains(Privilege::SELECT)
                    || (store.column_privileges(user, host, db, table).iter())
                        .any(|(_, privs)| privs.contains(Privilege::SELECT))
            });
            if !(may_show && may_read) {
                return Err(SqlError::view_not_explainable());
            }
        }
        Ok(())
    }

    /// Remembered for each version of the schema, because every statement asks.
    fn has_invoker_views(&self) -> bool {
        let look = || self.with_catalog(|cat| cat.views_cloned().iter().any(|view| view.invoker));
        let CatalogBackend::Shared(shared) = &self.catalog else {
            return look();
        };
        let version = shared.schema_version();
        match self.invoker_views.get() {
            Some((seen, any)) if seen == version => any,
            _ => {
                let any = look();
                self.invoker_views.set(Some((version, any)));
                any
            }
        }
    }
}
