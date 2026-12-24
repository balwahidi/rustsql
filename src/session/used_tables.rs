//! The tables that a statement uses, which its triggers must not change: error 1442.

use super::*;

impl Session {
    /// The tables that an insert reads for its rows and its assignments.
    pub(super) fn tables_insert_reads(&self, stmt: &InsertStmt<'_>) -> Vec<(String, String)> {
        let mut read = upsert_rows::tables_of_assignments(&stmt.on_duplicate);
        match &stmt.source {
            InsertSource::Values(rows) => {
                for expr in rows.iter().flatten().filter(|expr| expr_has_subquery(expr)) {
                    collect_expr_table_refs(expr, &mut read);
                }
            }
            InsertSource::Query(query) => collect_query_table_refs(query, &mut read),
        }
        self.tables_used(&read)
    }

    /// The tables that a multi-table statement joins and those that `exprs` read.
    pub(super) fn tables_joined<'e>(
        &self,
        from: &'e TableRef<'_>,
        joins: &'e [JoinClause<'_>],
        exprs: impl Iterator<Item = &'e Expr<'e>>,
    ) -> Vec<(String, String)> {
        let mut read = Vec::new();
        for table in std::iter::once(from).chain(joins.iter().map(|join| &join.table)) {
            match &table.source {
                TableSource::Named { schema, name } => {
                    let schema = schema.as_ref().map(|schema| schema.name.as_ref());
                    read.push((schema, name.name.as_ref()));
                }
                TableSource::Derived(query) => collect_query_table_refs(query, &mut read),
            }
        }
        for expr in exprs.chain(joins.iter().filter_map(|join| join.on.as_ref())) {
            collect_expr_table_refs(expr, &mut read);
        }
        self.tables_used(&read)
    }

    /// The database, in lower case, and the name of each table that `refs` name, directly or
    /// through views.
    pub(super) fn tables_used(&self, refs: &[(Option<&str>, &str)]) -> Vec<(String, String)> {
        let mut used = Vec::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();
        let mut names: Vec<(String, String)> = (refs.iter())
            .filter_map(|&(db, table)| {
                let db = db.or(self.config.database.as_deref())?;
                Some((db.to_owned(), table.to_owned()))
            })
            .collect();
        while let Some((db, name)) = names.pop() {
            if is_reserved_database_name(&db)
                || !seen.insert((db.to_ascii_lowercase(), name.clone()))
            {
                continue;
            }
            let ident = |name: &str| Ident {
                name: Cow::Owned(name.to_owned()),
                quoted: false,
                span: Span::new(0, 0, 1, 1),
            };
            let table = QualifiedTable {
                schema: Some(ident(&db)),
                table: ident(&name),
            };
            if self.is_temporary(&table) {
                continue;
            }
            if let Ok((db, _, schema)) = self.lookup_table_schema(&table, false) {
                used.push((db.to_ascii_lowercase(), schema.name));
            } else if let Some((view_db, view)) = self.lookup_view_def_in_db(&db, &name)
                && let Ok(body) = parse_query_body_standalone(&view.definition_sql, &self.config)
            {
                let mut read = Vec::new();
                collect_query_table_refs(&body, &mut read);
                names.extend(
                    (read.iter()).map(|(db, table)| {
                        (db.unwrap_or(&view_db).to_owned(), (*table).to_owned())
                    }),
                );
            }
        }
        used
    }
}
