//! What the caller needs to read a `SQL SECURITY INVOKER` view. Other views read their tables with
//! the rights of the server's administrator.

use super::*;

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
        let mut needed: Vec<(String, String)> = Vec::new();
        self.with_catalog(|cat| {
            let mut seen = HashSet::new();
            let mut open = vec![(db.to_owned(), name.to_owned())];
            while let Some((db, name)) = open.pop() {
                let Some(view) = cat.get_view_in_db(&db, &name).filter(|view| view.invoker) else {
                    continue;
                };
                if !seen.insert((db.clone(), name)) {
                    continue;
                }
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
                    let read = (schema.unwrap_or(&db).to_owned(), table.to_owned());
                    needed.push(read.clone());
                    open.push(read);
                }
            }
            Ok::<_, SqlError>(())
        })?;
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
