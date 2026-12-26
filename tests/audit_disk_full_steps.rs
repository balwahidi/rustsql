//! A disk that is full, or a sync that fails, at each step of a checkpoint and of a commit: what
//! was acknowledged stays, no LSN is used twice, and writes come back once there is room, unless a
//! sync failed.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rustsql::catalog::SharedCatalog;
use rustsql::storage::format::{PAGE_SIZE, StorageError, Superblock};
use rustsql::storage::pager::{PageStore, PageWriter};
use rustsql::storage::wal::{FaultDiskBackend, WAL_HEADER_SIZE, WalStore, inspect_wal_bytes};
use rustsql::storage::{PersistentStore, PersistentStoreConfig};
use rustsql::{Catalog, QueryOutput, Session, SessionConfig};

/// Which writes find no room.
#[derive(Default)]
struct Faults {
    /// Page 0 writes: this many are left out, the ones after them fail.
    page0: AtomicUsize,
    page0_full: AtomicBool,
    /// No room for the next log.
    next_log: AtomicBool,
    /// The next log cannot take the log's name.
    reset: AtomicBool,
    /// Appends get half of their bytes into the log.
    append: AtomicBool,
}

fn no_room() -> StorageError {
    StorageError::Io(io::Error::from(io::ErrorKind::StorageFull))
}

struct Pages {
    pages: Box<dyn PageStore>,
    disk: FaultDiskBackend,
    faults: Arc<Faults>,
}

fn write_page(
    faults: &Faults,
    pages: &mut dyn PageStore,
    id: u32,
    buf: &[u8; PAGE_SIZE],
) -> Result<(), StorageError> {
    if id == 0 && faults.page0_full.load(Ordering::SeqCst) {
        let left = faults.page0.load(Ordering::SeqCst);
        if left == 0 {
            return Err(no_room());
        }
        faults.page0.store(left - 1, Ordering::SeqCst);
    }
    pages.write_page(id, buf)
}

impl PageStore for Pages {
    fn page_count(&self) -> Result<u32, StorageError> {
        self.pages.page_count()
    }
    fn read_page(&mut self, id: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError> {
        self.pages.read_page(id, buf)
    }
    fn write_page(&mut self, id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        write_page(&self.faults, self.pages.as_mut(), id, buf)
    }
    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.pages.sync_all()
    }
    fn truncate_pages(&mut self, count: u32) -> Result<(), StorageError> {
        self.pages.truncate_pages(count)
    }
    fn page_writer(&self) -> Result<Option<Box<dyn PageWriter>>, StorageError> {
        Ok(Some(Box::new(Pages {
            pages: Box::new(self.disk.new_handles().0),
            disk: self.disk.clone(),
            faults: Arc::clone(&self.faults),
        })))
    }
}

impl PageWriter for Pages {
    fn write_page(&mut self, id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        write_page(&self.faults, self.pages.as_mut(), id, buf)
    }
    fn sync(&mut self) -> Result<(), StorageError> {
        self.pages.sync_all()
    }
}

struct Log {
    log: Box<dyn WalStore>,
    faults: Arc<Faults>,
}

impl WalStore for Log {
    fn len(&self) -> Result<u64, StorageError> {
        self.log.len()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.log.read_at(offset, buf)
    }
    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
        if self.faults.append.load(Ordering::SeqCst) {
            self.log.append(&bytes[..bytes.len() / 2])?;
            return Err(no_room());
        }
        self.log.append(bytes)
    }
    fn sync_data(&mut self) -> Result<(), StorageError> {
        self.log.sync_data()
    }
    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.log.sync_all()
    }
    fn truncate(&mut self, len: u64) -> Result<(), StorageError> {
        self.log.truncate(len)
    }
    fn prepare_reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        if self.faults.next_log.load(Ordering::SeqCst) {
            return Err(StorageError::DiskFull(
                "no room for the next log".to_owned(),
            ));
        }
        self.log.prepare_reset(header)
    }
    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        if self.faults.reset.load(Ordering::SeqCst) {
            return Err(StorageError::DiskFull("no room to rename".to_owned()));
        }
        self.log.reset(header)
    }
}

struct Server {
    disk: FaultDiskBackend,
    faults: Arc<Faults>,
    catalog: SharedCatalog,
    session: Session,
    /// The ids of the rows whose commit was acknowledged.
    ids: Vec<usize>,
}

impl Server {
    fn open(disk: FaultDiskBackend, faults: Arc<Faults>, ids: Vec<usize>) -> Self {
        let (pages, wal) = disk.new_handles();
        let pages = Pages {
            pages: Box::new(pages),
            disk: disk.clone(),
            faults: Arc::clone(&faults),
        };
        let wal = Log {
            log: Box::new(wal),
            faults: Arc::clone(&faults),
        };
        let (store, _) = PersistentStore::open_with_stores(
            Box::new(pages),
            Box::new(wal),
            PersistentStoreConfig::default(),
        )
        .unwrap();
        let catalog = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));
        let session = Session::with_shared_catalog(SessionConfig::default(), catalog.clone());
        Self {
            disk,
            faults,
            catalog,
            session,
            ids,
        }
    }

    /// Some rows, checkpointed, and more in the log.
    fn new() -> Self {
        let mut server = Self::open(FaultDiskBackend::new(), Arc::default(), Vec::new());
        server
            .session
            .execute_one("CREATE TABLE t (id INT PRIMARY KEY, x TEXT)")
            .unwrap();
        server.insert(40);
        server.catalog.checkpoint().unwrap();
        server.insert(40);
        server
    }

    fn try_insert(&mut self) -> Result<(), String> {
        let id = self.ids.last().map_or(0, |last| last + 1);
        let sql = format!("INSERT INTO t VALUES ({id}, '{}')", "x".repeat(600));
        match self.session.execute_one(&sql) {
            Ok(_) => {
                self.ids.push(id);
                Ok(())
            }
            Err(err) => Err(err.message),
        }
    }

    #[track_caller]
    fn insert(&mut self, count: usize) {
        for _ in 0..count {
            self.try_insert().expect("insert");
        }
    }

    #[track_caller]
    fn check(&mut self) {
        let rows = match self.session.execute_one("SELECT id FROM t ORDER BY id") {
            Ok(QueryOutput::Rows { rows, .. }) => rows,
            other => panic!("{other:?}"),
        };
        let found: Vec<String> = rows.iter().map(|row| row[0].to_string()).collect();
        let expected: Vec<String> = self.ids.iter().map(ToString::to_string).collect();
        assert_eq!(found, expected);
    }

    /// The process is killed and the power fails, then the server starts again.
    fn power_loss(self, faults: Arc<Faults>) -> Self {
        let Self { disk, ids, .. } = self;
        disk.simulate_power_loss();
        Self::open(disk, faults, ids)
    }

    /// The first LSN that one more commit puts into the log.
    #[track_caller]
    fn next_lsn_used(&mut self) -> u64 {
        let before = self.disk.durable_wal_bytes().len().max(WAL_HEADER_SIZE);
        self.insert(1);
        let log = self.disk.durable_wal_bytes();
        let appended = [&log[..WAL_HEADER_SIZE], &log[before..]].concat();
        inspect_wal_bytes(&appended).unwrap().first_lsn
    }

    /// The last LSN in the log.
    fn last_lsn(&self) -> u64 {
        inspect_wal_bytes(&self.disk.durable_wal_bytes())
            .unwrap()
            .last_lsn
    }

    fn checkpoint_lsn(&self) -> u64 {
        let db = self.disk.durable_db_bytes();
        let page0: [u8; PAGE_SIZE] = db[..PAGE_SIZE].try_into().unwrap();
        Superblock::decode_without_size_check(&page0)
            .unwrap()
            .0
            .checkpoint_lsn
    }

    /// Everything is there after a power failure, and new commits get new numbers.
    fn survives_power_loss(mut self) {
        let used = self.last_lsn().max(self.checkpoint_lsn());
        let mut server = self.power_loss(Arc::default());
        server.check();
        // Once more before the first commit.
        server = server.power_loss(Arc::default());
        let lsn = server.next_lsn_used();
        assert!(
            lsn > used,
            "LSN {lsn} is used twice (up to {used} were used)"
        );
        server.check();
        server.catalog.checkpoint().unwrap();
        server.insert(1);
        self = server.power_loss(Arc::default());
        self.check();
    }
}

fn arm(flag: &AtomicBool) {
    flag.store(true, Ordering::SeqCst);
}

fn disarm(flag: &AtomicBool) {
    flag.store(false, Ordering::SeqCst);
}

#[track_caller]
fn disk_full(server: &Server) {
    let err = server.catalog.checkpoint().expect_err("the disk is full");
    assert!(matches!(err, StorageError::DiskFull(_)), "{err}");
    assert!(!server.catalog.is_halted());
}

/// Until the log ends in the checkpoint, commits go on and the checkpoint is tried again.
#[test]
fn commits_go_on_when_there_is_no_room_before_the_log_is_sealed() {
    type Fault = fn(&Faults) -> &AtomicBool;
    let steps: [(&str, Fault); 3] = [
        ("page 0 of the flush", |f| &f.page0_full),
        ("the next log", |f| &f.next_log),
        ("the checkpoint frame", |f| &f.append),
    ];
    for (step, fault) in steps {
        for gets_room in [true, false] {
            println!("{step}, gets room: {gets_room}");
            let mut server = Server::new();
            arm(fault(&server.faults));
            disk_full(&server);
            if step == "the checkpoint frame" {
                // Appends of commits find no room either, until it is there again.
                disarm(fault(&server.faults));
            }
            server.insert(5);
            server.check();
            if gets_room {
                disarm(fault(&server.faults));
                server.catalog.checkpoint().expect("there is room");
                server.insert(5);
                server.check();
            }
            server.survives_power_loss();
        }
    }
}

/// With the checkpoint at the end of the log there is nowhere to write a commit until Page 0 and
/// the next log are there. Commits are refused, reads go on, and the next commit finishes it.
#[test]
fn a_sealed_log_is_finished_by_the_next_commit() {
    type Arm = fn(&Faults);
    type Disarm = fn(&Faults);
    let steps: [(&str, Arm, Disarm); 2] = [
        (
            "page 0 after the frame",
            |f| {
                f.page0.store(1, Ordering::SeqCst);
                arm(&f.page0_full);
            },
            |f| disarm(&f.page0_full),
        ),
        (
            "the rename of the next log",
            |f| arm(&f.reset),
            |f| disarm(&f.reset),
        ),
    ];
    for (step, fail, repair) in steps {
        for ending in ["crash", "commit", "checkpoint"] {
            println!("{step}, then {ending}");
            let mut server = Server::new();
            fail(&server.faults);
            disk_full(&server);
            let sealed = server.disk.durable_wal_bytes();
            for _ in 0..3 {
                let message = server.try_insert().expect_err("no room");
                assert!(message.contains("disk full"), "{message}");
                server.check();
                disk_full(&server);
            }
            assert!(!server.catalog.is_halted());
            // Nothing is appended behind the checkpoint.
            assert_eq!(server.disk.durable_wal_bytes(), sealed);
            match ending {
                "commit" => {
                    repair(&server.faults);
                    // A commit does not try again right away.
                    std::thread::sleep(Duration::from_millis(1100));
                    server.insert(5);
                    server.check();
                }
                "checkpoint" => {
                    repair(&server.faults);
                    server.catalog.checkpoint().expect("there is room");
                    server.insert(5);
                    server.check();
                }
                _ => {}
            }
            server.survives_power_loss();
        }
    }
}

/// A restart on a disk that is still full opens the database for reading, and writes come back
/// once there is room.
#[test]
fn a_database_with_a_sealed_log_opens_on_a_full_disk() {
    for fault in ["page 0", "the next log", "the rename"] {
        println!("{fault}");
        let server = Server::new();
        arm(&server.faults.reset);
        disk_full(&server);
        let used = server.last_lsn();

        let faults = Arc::new(Faults::default());
        match fault {
            "page 0" => arm(&faults.page0_full),
            "the next log" => arm(&faults.next_log),
            _ => arm(&faults.reset),
        }
        let mut server = server.power_loss(faults);
        server.check();
        assert!(!server.catalog.is_halted());
        server.try_insert().expect_err("no room");
        disarm(&server.faults.page0_full);
        disarm(&server.faults.next_log);
        disarm(&server.faults.reset);
        server.catalog.checkpoint().expect("there is room");
        let lsn = server.next_lsn_used();
        assert!(lsn > used, "{lsn} {used}");
        server.survives_power_loss();
    }
}

/// A full disk can show at the sync. Then nobody knows what is on the disk.
#[test]
fn a_full_disk_at_a_sync_halts() {
    for target in ["rustsql.db", "rustsql.wal"] {
        println!("{target}");
        let mut server = Server::new();
        match target {
            "rustsql.db" => server.disk.arm_fail_db_sync(0, io::ErrorKind::StorageFull),
            _ => server
                .disk
                .arm_fail_wal_sync(0, io::ErrorKind::StorageFull, false),
        }
        server.catalog.checkpoint().expect_err("the sync failed");
        assert!(server.catalog.is_halted());
        server.try_insert().expect_err("halted until the restart");
        server.check();
        server.disk.clear_faults();
        server.survives_power_loss();
    }
}
