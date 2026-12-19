//! Bounded logical verification for online backups. The staging directory owns all
//! scratch files, including partial runs on errors and cancellation.
use super::*;
use crate::storage::btree::BTree;
use crate::storage::format::{MAX_VALUE_BYTES, decode_row};
use std::io::{BufReader, BufWriter};

const RUN_BYTES: usize = 2 * 1024 * 1024;

struct Run {
    path: PathBuf,
    count: u64,
}

struct Rows {
    input: BufReader<File>,
    remaining: u64,
}

impl Rows {
    fn open(run: &Run) -> Result<Self, StorageError> {
        Ok(Self {
            input: BufReader::new(File::open(&run.path)?),
            remaining: run.count,
        })
    }

    fn next(&mut self, columns: &[ColumnDef]) -> Result<Option<Vec<Value>>, StorageError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let mut len = [0; 4];
        self.input.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_VALUE_BYTES {
            return Err(StorageError::Io(std::io::Error::other(
                "invalid backup sort row size",
            )));
        }
        let mut data = vec![0; len];
        self.input.read_exact(&mut data)?;
        self.remaining -= 1;
        decode_row(&data, columns).map(Some)
    }
}

fn emit(out: &mut BufWriter<File>, row: &[Value]) -> Result<(), StorageError> {
    let bytes = encode_row(row);
    out.write_all(&(bytes.len() as u32).to_le_bytes())?;
    out.write_all(&bytes)?;
    Ok(())
}

struct Sort<'a> {
    dir: &'a Path,
    columns: Vec<ColumnDef>,
    cancel: BackupCancel<'a>,
    seq: usize,
    prefix: &'static str,
}

impl Sort<'_> {
    fn create(&mut self, count: u64) -> Result<(Run, BufWriter<File>), StorageError> {
        let path = self.dir.join(format!("{}-{}", self.prefix, self.seq));
        self.seq += 1;
        let file = File::create_new(&path)?;
        Ok((Run { path, count }, BufWriter::new(file)))
    }

    fn check(&self) -> Result<(), StorageError> {
        if self.cancel.interrupted() {
            return Err(StorageError::Io(std::io::Error::other(
                "backup interrupted",
            )));
        }
        Ok(())
    }

    fn merge(&mut self, left: Run, right: Run) -> Result<Run, StorageError> {
        let (run, mut out) = self.create(left.count + right.count)?;
        {
            let mut a = Rows::open(&left)?;
            let mut b = Rows::open(&right)?;
            let mut x = a.next(&self.columns)?;
            let mut y = b.next(&self.columns)?;
            while x.is_some() || y.is_some() {
                self.check()?;
                if let Some(row) = &x
                    && y.as_ref().is_none_or(|r| row <= r)
                {
                    emit(&mut out, row)?;
                    x = a.next(&self.columns)?;
                } else if let Some(row) = &y {
                    emit(&mut out, row)?;
                    y = b.next(&self.columns)?;
                }
            }
            out.flush()?;
        }
        fs::remove_file(left.path)?;
        fs::remove_file(right.path)?;
        Ok(run)
    }

    fn flush(
        &mut self,
        rows: &mut Vec<Vec<Value>>,
        levels: &mut Vec<Option<Run>>,
    ) -> Result<(), StorageError> {
        rows.sort();
        let (mut run, mut out) = self.create(rows.len() as u64)?;
        for row in rows.drain(..) {
            emit(&mut out, &row)?;
        }
        out.flush()?;
        drop(out);
        // Binary carries keep the number of live runs logarithmic and only two files open for reading.
        for level in levels.iter_mut() {
            match level.take() {
                Some(old) => run = self.merge(old, run)?,
                None => {
                    *level = Some(run);
                    return Ok(());
                }
            }
        }
        levels.push(Some(run));
        Ok(())
    }

    fn sorted(
        &mut self,
        store: &mut PersistentStore,
        table: &str,
        projection: Option<&[usize]>,
    ) -> Result<Run, StorageError> {
        let entry = store
            .get_entry(table)
            .ok_or_else(|| StorageError::Io(std::io::Error::other("missing backup table")))?;
        let root = entry.root_page_id;
        let cols = entry.schema.columns.clone();
        self.columns = match projection {
            None => cols.clone(),
            Some(_) => {
                // Use the engine's composite index keys for FK equality, including text collations.
                let mut key = cols[0].clone();
                key.col_type = ColumnType::Blob;
                vec![key]
            }
        };
        let mut levels = Vec::new();
        let mut rows = Vec::new();
        let mut bytes = 0;
        BTree::visit_range(store.pager_mut(), root, None, true, None, true, |_, raw| {
            self.check()?;
            let row = decode_row(raw, &cols)?;
            let row = if let Some(indices) = projection {
                let (key, has_null) = encode_index_prefix(&row, &cols, indices)?;
                if has_null {
                    return Ok(true);
                }
                vec![Value::Bytes(key.into_boxed_slice())]
            } else {
                row
            };
            bytes +=
                raw.len() + std::mem::size_of_val(row.as_slice()) + std::mem::size_of_val(&row);
            rows.push(row);
            if bytes >= RUN_BYTES {
                self.flush(&mut rows, &mut levels)?;
                bytes = 0;
            }
            Ok(true)
        })?;
        if !rows.is_empty() || levels.is_empty() {
            self.flush(&mut rows, &mut levels)?;
        }
        let mut runs = levels.into_iter().flatten().rev();
        let first = runs
            .next()
            .ok_or_else(|| StorageError::Io(std::io::Error::other("missing sorted run")))?;
        runs.try_fold(first, |a, b| self.merge(a, b))
    }
}

fn sorted<'a>(
    store: &mut PersistentStore,
    table: &str,
    dir: &'a Path,
    cancel: BackupCancel<'a>,
    prefix: &'static str,
    projection: Option<&[usize]>,
) -> Result<(Run, Vec<ColumnDef>), SqlError> {
    let mut sorter = Sort {
        dir,
        columns: Vec::new(),
        cancel,
        seq: 0,
        prefix,
    };
    let result = sorter.sorted(store, table, projection);
    check_backup_cancelled(cancel)?;
    Ok((result?, sorter.columns))
}

pub(super) fn check_fk(
    store: &mut PersistentStore,
    dir: &Path,
    cancel: BackupCancel<'_>,
    parent: (&str, &[usize]),
    child: (&str, &[usize]),
    name: &str,
) -> Result<(), SqlError> {
    let (pr, pc) = sorted(store, parent.0, dir, cancel, "parent", Some(parent.1))?;
    let (cr, cc) = sorted(store, child.0, dir, cancel, "child", Some(child.1))?;
    {
        let mut parents = Rows::open(&pr)?;
        let mut children = Rows::open(&cr)?;
        let mut current = parents.next(&pc)?;
        while let Some(key) = children.next(&cc)? {
            check_backup_cancelled(cancel)?;
            while current.as_ref().is_some_and(|p| p < &key) {
                check_backup_cancelled(cancel)?;
                current = parents.next(&pc)?;
            }
            if current.as_ref() != Some(&key) {
                return Err(SqlError::storage(format!(
                    "hot backup failed foreign key integrity check: {}.{name}",
                    child.0
                )));
            }
        }
    }
    fs::remove_file(pr.path).map_err(StorageError::from)?;
    fs::remove_file(cr.path).map_err(StorageError::from)?;
    Ok(())
}

pub(super) fn digests(
    catalog: &mut Catalog,
    dir: &Path,
    cancel: BackupCancel<'_>,
) -> Result<BTreeMap<String, TableDigest>, SqlError> {
    let names: Vec<_> = catalog.table_names().map(str::to_owned).collect();
    let mut digests = BTreeMap::new();
    for name in names {
        let schema_sha256 = hash_logical_schema(catalog.get_schema(&name)?);
        let store = catalog
            .persistent_store_mut()
            .ok_or_else(|| SqlError::storage("expected persistent backup"))?;
        let (run, columns) = sorted(store, &name, dir, cancel, "digest", None)?;
        let mut h = Sha256::new();
        h.update(b"RSQL_ROWS_V1");
        h.update(run.count.to_le_bytes());
        let mut input = Rows::open(&run)?;
        while let Some(row) = input.next(&columns)? {
            check_backup_cancelled(cancel)?;
            h.update((row.len() as u32).to_le_bytes());
            for val in &row {
                hash_value(&mut h, val);
            }
        }
        drop(input);
        fs::remove_file(run.path).map_err(StorageError::from)?;
        digests.insert(
            format_storage_key_for_stats(&name),
            TableDigest {
                schema_sha256,
                rows_sha256: hex_lower(&h.finalize()),
                row_count: run.count,
            },
        );
    }
    Ok(digests)
}
