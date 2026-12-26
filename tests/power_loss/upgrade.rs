//! The first start of a newer build, which makes index keys again: the database is made to say
//! that an older build made its keys, and the start that builds them again is cut.

use std::fs;
use std::path::Path;

use rustsql::storage::format::{
    PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, Superblock, stamp_page_checksum,
};

use crate::harness::{Ledger, Normal, Workload};
use crate::sql::{DATA_DIR, Steps};
use crate::workloads::{open, prepare, session, sql_workload, text};

pub const INDEX_REBUILD: Workload = Workload {
    // Each recovery of an image from before the end of the start builds the keys again.
    normal: Normal {
        images: 3,
        random: 4,
        second: 1,
    },
    ..sql_workload("index_rebuild", setup, rebuild)
};

/// The catalog sections that say which revision of the keys a database has: tag and length.
const COMPUTED_KEYS: [u8; 6] = [0x40, 0, 4, 0, 0, 0];
const TEXT_KEYS: [u8; 6] = [0, 1, 8, 0, 0, 0];

fn setup(root: &Path) {
    let rows: Vec<String> = (1..=50)
        .map(|id| {
            let word = ["Apfel", "apple", "Banane", "cherry", "Zebra"][id % 5];
            format!("('{word}-{id}', '{}', {id})", text(id as u64, 60))
        })
        .collect();
    prepare(
        root,
        &[
            "CREATE TABLE t (name VARCHAR(100) COLLATE utf8mb4_0900_ai_ci PRIMARY KEY, \
             body VARCHAR(200) COLLATE utf8mb4_general_ci NOT NULL, \
             n INT NOT NULL, twice INT AS (n * 2) VIRTUAL, KEY body_idx (body), \
             KEY twice_idx (twice), KEY upper_idx ((UPPER(name))), FULLTEXT KEY words (body))",
            &format!("INSERT INTO t (name, body, n) VALUES {}", rows.join(", ")),
            "CREATE TABLE u (id INT PRIMARY KEY, tag VARCHAR(40) COLLATE utf8mb4_0900_ai_ci NOT NULL, UNIQUE KEY tag_idx (tag))",
            "INSERT INTO u VALUES (1, 'Red'), (2, 'green'), (3, 'Blue')",
        ],
    );
    open(root).checkpoint().expect("checkpoint");
    let old = revisions(root, Some([0, 0]));
    assert_ne!(
        old,
        [0, 0],
        "the keys are of this build before they are made old"
    );
}

/// The revisions that the catalog names, of computed and of text keys. With `change` the catalog
/// then names these instead.
fn revisions(root: &Path, change: Option<[u32; 2]>) -> [u32; 2] {
    let path = root.join(DATA_DIR).join("rustsql.db");
    let mut db = fs::read(&path).expect("the database");
    let pages = (db.len() / PAGE_SIZE) as u32;
    let superblock =
        Superblock::decode_and_verify(db[..PAGE_SIZE].try_into().unwrap(), pages).expect("page 0");
    let id = superblock.catalog_root_page;
    let start = id as usize * PAGE_SIZE;
    let page: &mut [u8; PAGE_SIZE] = (&mut db[start..start + PAGE_SIZE]).try_into().unwrap();
    let header = PageHeader::decode(page, id).expect("the catalog page");
    assert_eq!(header.aux1, 0, "a catalog of one page");
    let catalog = &mut page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + header.aux0 as usize];
    let mut found = [0; 2];
    for (k, section) in [COMPUTED_KEYS, TEXT_KEYS].into_iter().enumerate() {
        // The sections come after the tables, so the last bytes like this are the section.
        let at = (0..catalog.len() - 6)
            .rfind(|&at| catalog[at..at + 6] == section)
            .expect("the section")
            + 6;
        found[k] = u32::from_le_bytes(catalog[at..at + 4].try_into().unwrap());
        if let Some(change) = change {
            catalog[at..at + 4].copy_from_slice(&change[k].to_le_bytes());
        }
    }
    if change.is_some() {
        stamp_page_checksum(page);
        fs::write(&path, db).expect("write the database");
    }
    found
}

fn rebuild(root: &Path, ledger: &Ledger, _seed: u64) {
    // The start itself changes no facts.
    let start = ledger.begin();
    let catalog = open(root);
    ledger.confirm(start, Vec::new());
    let mut steps = Steps::new(session(&catalog), ledger);
    steps.step(&["INSERT INTO t (name, body, n) VALUES ('new-1', 'after the start', 1000)"]);
    catalog.checkpoint().expect("checkpoint");
    assert_ne!(
        revisions(root, None),
        [0, 0],
        "the keys were not built again"
    );
    steps.step(&["DELETE FROM t WHERE n % 11 = 0"]);
}
