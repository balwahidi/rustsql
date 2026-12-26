//! A disk that is full while a checkpoint writes the pages: nothing is lost, writes go on, and the
//! next checkpoint writes the same pages once there is room.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rustsql::catalog::SharedCatalog;

use rustsql::storage::format::{PAGE_SIZE, StorageError};
use rustsql::storage::pager::{PageStore, PageWriter};
use rustsql::storage::wal::{FaultDiskBackend, WAL_HEADER_SIZE, WalStore, inspect_wal_bytes};
use rustsql::storage::{PersistentStore, PersistentStoreConfig};
use rustsql::{Catalog, QueryOutput, Session, SessionConfig};

/// The pages of `disk`, on which only a few more fit while `full` is set.
struct SmallDisk<P> {
    pages: P,
    disk: FaultDiskBackend,
    full: Arc<AtomicBool>,
    refused: Arc<AtomicUsize>,
}

struct Writer {
    pages: Box<dyn PageStore>,
    full: Arc<AtomicBool>,
    refused: Arc<AtomicUsize>,
    room: usize,
}

fn no_room(refused: &AtomicUsize) -> StorageError {
    refused.fetch_add(1, Ordering::SeqCst);
    StorageError::Io(io::Error::from(io::ErrorKind::StorageFull))
}

impl<P: PageStore> PageStore for SmallDisk<P> {
    fn page_count(&self) -> Result<u32, StorageError> {
        self.pages.page_count()
    }
    fn read_page(&mut self, id: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError> {
        self.pages.read_page(id, buf)
    }
    fn write_page(&mut self, id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        if self.full.load(Ordering::SeqCst) {
            return Err(no_room(&self.refused));
        }
        self.pages.write_page(id, buf)
    }
    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.pages.sync_all()
    }
    fn truncate_pages(&mut self, count: u32) -> Result<(), StorageError> {
        self.pages.truncate_pages(count)
    }
    fn page_writer(&self) -> Result<Option<Box<dyn PageWriter>>, StorageError> {
        Ok(Some(Box::new(Writer {
            pages: Box::new(self.disk.new_handles().0),
            full: Arc::clone(&self.full),
            refused: Arc::clone(&self.refused),
            room: 3,
        })))
    }
}

impl PageWriter for Writer {
    fn write_page(&mut self, id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        if self.full.load(Ordering::SeqCst) {
            if self.room == 0 {
                return Err(no_room(&self.refused));
            }
            self.room -= 1;
        }
        self.pages.write_page(id, buf)
    }
    fn sync(&mut self) -> Result<(), StorageError> {
        self.pages.sync_all()
    }
}

struct Server {
    disk: FaultDiskBackend,
    full: Arc<AtomicBool>,
    refused: Arc<AtomicUsize>,
    catalog: SharedCatalog,
    session: Session,
}

impl Server {
    fn open(disk: FaultDiskBackend, max_cached_pages: usize) -> Self {
        let (full, refused) = (Arc::default(), Arc::default());
        let (pages, wal) = disk.new_handles();
        let pages = SmallDisk {
            pages,
            disk: disk.clone(),
            full: Arc::clone(&full),
            refused: Arc::clone(&refused),
        };
        let config = PersistentStoreConfig {
            max_cached_pages,
            ..PersistentStoreConfig::default()
        };
        let (store, _) =
            PersistentStore::open_with_stores(Box::new(pages), Box::new(wal), config).unwrap();
        let catalog = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));
        let session = Session::with_shared_catalog(SessionConfig::default(), catalog.clone());
        Self {
            disk,
            full,
            refused,
            catalog,
            session,
        }
    }

    fn insert(&mut self, ids: std::ops::Range<usize>) {
        for from in ids.clone().step_by(50) {
            let rows: Vec<String> = (from..ids.end.min(from + 50))
                .map(|id| format!("({id}, {}, '{}')", id * 7 % 1000, "x".repeat(900)))
                .collect();
            let sql = format!("INSERT INTO t VALUES {}", rows.join(", "));
            self.session.execute_one(&sql).expect("insert");
        }
    }

    fn check(&mut self, count: usize) {
        let sum: usize = (0..count).sum();
        for index in ["PRIMARY", "k"] {
            let sql = format!("SELECT COUNT(*), SUM(id) FROM t FORCE INDEX ({index}) WHERE k >= 0");
            match self.session.execute_one(&sql) {
                Ok(QueryOutput::Rows { rows, .. }) => {
                    let row: Vec<String> = rows[0].iter().map(ToString::to_string).collect();
                    assert_eq!(row, [count.to_string(), sum.to_string()], "{index}");
                }
                other => panic!("{other:?}"),
            }
        }
        match self.session.execute_one("CHECK TABLE t") {
            Ok(QueryOutput::Rows { rows, .. }) => {
                assert_eq!(rows.last().unwrap()[3].to_string(), "OK", "{rows:?}");
            }
            other => panic!("{other:?}"),
        }
    }
}

const TABLE: &str = "CREATE TABLE t (id INT PRIMARY KEY, k INT, x TEXT, KEY k (k))";

#[test]
fn writes_go_on_after_a_checkpoint_on_a_full_disk() {
    // With few cached pages, others have to stay in memory while they cannot be written.
    for max_cached_pages in [4096, 40] {
        for gets_room in [true, false] {
            let mut server = Server::open(FaultDiskBackend::new(), max_cached_pages);
            server.session.execute_one(TABLE).unwrap();
            server.insert(0..500);
            server.catalog.checkpoint().expect("there is room");
            // Automatic checkpoints find the disk full as well, which no commit reports.
            server.full.store(true, Ordering::SeqCst);
            server.insert(500..900);
            for round in 0..3 {
                let err = server.catalog.checkpoint().expect_err("the disk is full");
                assert!(matches!(err, StorageError::DiskFull(_)), "{err}");
                assert!(!server.catalog.is_halted());
                server.insert(900 + round * 100..1000 + round * 100);
            }
            assert!(server.refused.load(Ordering::SeqCst) > 0);
            server.check(1200);

            let mut count = 1200;
            if gets_room {
                server.full.store(false, Ordering::SeqCst);
                server.catalog.checkpoint().expect("there is room again");
                server.check(1200);
                server.insert(1200..1300);
                count = 1300;
            }
            let disk = server.disk.clone();
            drop(server);
            disk.simulate_power_loss();
            let mut server = Server::open(disk, max_cached_pages);
            server.check(count);
            server.insert(count..count + 50);
            server.catalog.checkpoint().unwrap();
            server.check(count + 50);
        }
    }
}

/// A crash, or a full disk, can leave the checkpoint's record at the end of the log before Page 0
/// notes it. The restart that recycles the log must not give its LSN out again.
#[test]
fn the_lsn_of_a_checkpoint_record_is_not_used_again_after_restarts() {
    let mut server = Server::open(FaultDiskBackend::new(), 4096);
    server.session.execute_one(TABLE).unwrap();
    server.insert(0..50);
    let record_lsn = {
        let mut catalog = server.catalog.lock();
        let store = catalog.persistent_store_mut().unwrap();
        let wal = store.wal_coordinator();
        store.checkpoint_flush_only(wal.synced_lsn()).unwrap();
        let checkpoint = wal.append_checkpoint_frame_and_sync(wal.synced_lsn());
        checkpoint.unwrap().cp_frame_lsn
    };
    // Killed here, and again before anything new was committed.
    for _ in 0..2 {
        let disk = server.disk.clone();
        drop(server);
        disk.simulate_power_loss();
        server = Server::open(disk, 4096);
    }
    server.check(50);
    server.insert(50..51);
    let log = inspect_wal_bytes(&server.disk.durable_wal_bytes()).unwrap();
    assert!(
        log.first_lsn > record_lsn,
        "LSN {} is used again after {record_lsn}",
        log.first_lsn
    );
}

/// A log in which a sync fails inside an append once `failing` is set, and which counts what is
/// done to it after that.
struct UnsyncedLog<W> {
    log: W,
    failing: Arc<AtomicBool>,
    failed: bool,
    after: Arc<AtomicUsize>,
}

impl<W: WalStore> UnsyncedLog<W> {
    fn touched(&self) {
        if self.failed {
            self.after.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl<W: WalStore> WalStore for UnsyncedLog<W> {
    fn len(&self) -> Result<u64, StorageError> {
        self.log.len()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.log.read_at(offset, buf)
    }
    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
        self.touched();
        if self.failing.load(Ordering::SeqCst) {
            self.failed = true;
            return Err(StorageError::WalHalted("the sync failed".to_owned()));
        }
        self.log.append(bytes)
    }
    fn sync_data(&mut self) -> Result<(), StorageError> {
        self.touched();
        self.log.sync_data()
    }
    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.touched();
        self.log.sync_all()
    }
    fn truncate(&mut self, len: u64) -> Result<(), StorageError> {
        self.touched();
        self.log.truncate(len)
    }
    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        self.log.reset(header)
    }
}

/// A failed sync must not be followed by a cut and another sync, which would report success
/// whatever is on the disk.
#[test]
fn a_sync_that_fails_in_an_append_halts_the_log() {
    for replicated in [false, true] {
        let disk = FaultDiskBackend::new();
        let (pages, log) = disk.new_handles();
        let (failing, after) = (Arc::default(), Arc::default());
        let log = UnsyncedLog {
            log,
            failing: Arc::clone(&failing),
            failed: false,
            after: Arc::clone(&after),
        };
        let config = PersistentStoreConfig::default();
        let (store, _) =
            PersistentStore::open_with_stores(Box::new(pages), Box::new(log), config).unwrap();
        let wal = store.wal_coordinator();
        let catalog = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));
        let mut session = Session::with_shared_catalog(SessionConfig::default(), catalog.clone());
        session.execute_one(TABLE).unwrap();

        failing.store(true, Ordering::SeqCst);
        if replicated {
            wal.append_replicated_frames_and_sync(&[0; 64])
                .expect_err("the sync failed");
        } else {
            session
                .execute_one("INSERT INTO t VALUES (1, 1, 'x')")
                .expect_err("the sync failed");
        }
        assert!(catalog.is_halted() || wal.is_halted());
        assert_eq!(after.load(Ordering::SeqCst), 0, "replicated: {replicated}");
    }
}
