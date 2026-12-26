//! The file system as the durable paths see it.
//!
//! Everything that writes something which has to survive a power failure goes through here:
//! the database, its logs, accounts, settings, the archive, backup and restore. Spill files,
//! temporary files of a statement, input files and server logs do not.
//!
//! The types and functions behave as those of `std::fs` of the same name. A [`DiskObserver`] can
//! be registered for a directory: it is told of each operation that changes something there when
//! it starts and when it has ended, and can make it fail. The power loss simulation records a
//! workload that way (`tests/power_loss`). With no observer the cost is one atomic load.
//!
//! An observer tells files apart by [`FileId`], not by name: a handle keeps its file when that is
//! renamed or removed. Observers need Unix.

use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

/// The device and inode of a file. Unique among the files that exist at one time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId(pub u64, pub u64);

impl FileId {
    pub fn of(metadata: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self(metadata.dev(), metadata.ino())
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            Self(0, 0)
        }
    }
}

/// An operation that changes something. Paths are absolute; that of an open file is the one it
/// was opened with, which need not be its name any more.
#[derive(Debug, Clone, Copy)]
pub enum Op<'a> {
    /// An open made a new file. `file` is known when the operation has ended.
    Create {
        path: &'a Path,
        file: Option<FileId>,
    },
    /// After the operation `data` is what was written, which can be less than was asked.
    Write {
        path: &'a Path,
        file: FileId,
        offset: u64,
        data: &'a [u8],
    },
    /// Also an open that emptied a file.
    SetLen {
        path: &'a Path,
        file: FileId,
        len: u64,
    },
    /// `fdatasync` (`data_only`) or `fsync` of a file.
    Sync {
        path: &'a Path,
        file: FileId,
        data_only: bool,
    },
    SyncDir {
        path: &'a Path,
    },
    Rename {
        from: &'a Path,
        to: &'a Path,
    },
    Remove {
        path: &'a Path,
    },
    Mkdir {
        path: &'a Path,
    },
    Rmdir {
        path: &'a Path,
    },
}

/// What an observer lets an operation do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Go {
    All,
    /// A write takes only so many bytes, as on a disk that fills up. Other operations go on.
    Short(usize),
}

pub trait DiskObserver: Send + Sync {
    /// Called before the operation. An error is returned to the caller instead of doing it.
    fn before(&self, _seq: u64, _op: &Op<'_>) -> io::Result<Go> {
        Ok(Go::All)
    }

    /// Called after it, with the same `seq`; `ok` is false if it failed or was not done.
    fn after(&self, seq: u64, op: &Op<'_>, ok: bool);
}

type Observers = Vec<(u64, PathBuf, Arc<dyn DiskObserver>)>;

static WATCHERS: AtomicUsize = AtomicUsize::new(0);
static OBSERVERS: RwLock<Observers> = RwLock::new(Vec::new());
static SEQ: AtomicU64 = AtomicU64::new(1);

/// Keeps an observer registered.
#[must_use = "the observer is removed when this is dropped"]
pub struct Observing {
    id: u64,
}

impl Drop for Observing {
    fn drop(&mut self) {
        let mut observers = OBSERVERS.write().unwrap_or_else(PoisonError::into_inner);
        observers.retain(|(id, ..)| *id != self.id);
        WATCHERS.store(observers.len(), Ordering::SeqCst);
    }
}

/// Reports every operation below `dir`, which has to exist, to `observer`. Paths are compared as
/// written, so use the canonical form of `dir` both here and for what is opened below it.
pub fn observe(dir: &Path, observer: Arc<dyn DiskObserver>) -> io::Result<Observing> {
    let dir = fs::canonicalize(dir)?;
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut observers = OBSERVERS.write().unwrap_or_else(PoisonError::into_inner);
    observers.push((id, dir, observer));
    WATCHERS.store(observers.len(), Ordering::SeqCst);
    Ok(Observing { id })
}

fn watched() -> bool {
    WATCHERS.load(Ordering::Acquire) != 0
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// One operation on the way through the observers of the paths it touches.
struct Call {
    seq: u64,
    observers: Vec<Arc<dyn DiskObserver>>,
}

impl Call {
    fn begin(paths: &[&Path], op: &Op<'_>) -> io::Result<(Self, Go)> {
        let observers = OBSERVERS
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, dir, _)| paths.iter().any(|path| path.starts_with(dir)))
            .map(|(.., observer)| Arc::clone(observer))
            .collect::<Vec<_>>();
        let call = Self {
            seq: SEQ.fetch_add(1, Ordering::Relaxed),
            observers,
        };
        let mut go = Go::All;
        for (index, observer) in call.observers.iter().enumerate() {
            match observer.before(call.seq, op) {
                Ok(Go::All) => {}
                Ok(short) => go = short,
                Err(err) => {
                    for told in &call.observers[..=index] {
                        told.after(call.seq, op, false);
                    }
                    return Err(err);
                }
            }
        }
        Ok((call, go))
    }

    fn end(&self, op: &Op<'_>, ok: bool) {
        for observer in &self.observers {
            observer.after(self.seq, op, ok);
        }
    }
}

/// Runs `run` as the operation `op`.
fn report<T>(paths: &[&Path], op: Op<'_>, run: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let (call, _) = Call::begin(paths, &op)?;
    let result = run();
    call.end(&op, result.is_ok());
    result
}

/// `std::fs::File`.
#[derive(Debug)]
pub struct File {
    inner: fs::File,
    path: PathBuf,
    append: bool,
}

impl File {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        OpenOptions::new().read(true).open(path)
    }

    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
    }

    pub fn create_new(path: impl AsRef<Path>) -> io::Result<Self> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
    }

    pub fn options() -> OpenOptions {
        OpenOptions::new()
    }

    pub fn metadata(&self) -> io::Result<fs::Metadata> {
        self.inner.metadata()
    }

    pub fn set_permissions(&self, permissions: fs::Permissions) -> io::Result<()> {
        self.inner.set_permissions(permissions)
    }

    pub fn try_lock(&self) -> Result<(), fs::TryLockError> {
        self.inner.try_lock()
    }

    pub fn try_lock_shared(&self) -> Result<(), fs::TryLockError> {
        self.inner.try_lock_shared()
    }

    pub fn unlock(&self) -> io::Result<()> {
        self.inner.unlock()
    }

    pub fn set_len(&self, len: u64) -> io::Result<()> {
        if !watched() {
            return self.inner.set_len(len);
        }
        let path = absolute(&self.path);
        let op = Op::SetLen {
            path: &path,
            file: FileId::of(&self.inner.metadata()?),
            len,
        };
        report(&[&path], op, || self.inner.set_len(len))
    }

    pub fn sync_data(&self) -> io::Result<()> {
        if !watched() {
            return self.inner.sync_data();
        }
        self.sync_watched(true, || self.inner.sync_data())
    }

    pub fn sync_all(&self) -> io::Result<()> {
        if !watched() {
            return self.inner.sync_all();
        }
        self.sync_watched(false, || self.inner.sync_all())
    }

    fn sync_watched(
        &self,
        data_only: bool,
        sync: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let path = absolute(&self.path);
        let metadata = self.inner.metadata()?;
        let op = if metadata.is_dir() {
            Op::SyncDir { path: &path }
        } else {
            Op::Sync {
                path: &path,
                file: FileId::of(&metadata),
                data_only,
            }
        };
        report(&[&path], op, sync)
    }

    /// Fills `buf` from the bytes at `offset`, without moving the position.
    #[cfg(unix)]
    pub fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(&self.inner, buf, offset)
    }

    fn write_watched(&mut self, buf: &[u8]) -> io::Result<usize> {
        let path = absolute(&self.path);
        let metadata = self.inner.metadata()?;
        let file = FileId::of(&metadata);
        let offset = if self.append {
            metadata.len()
        } else {
            // A device such as `/dev/stdout` has no position.
            self.inner.stream_position().unwrap_or(0)
        };
        let op = |offset, data| Op::Write {
            path: &path,
            file,
            offset,
            data,
        };
        let (call, go) = Call::begin(&[&path], &op(offset, buf))?;
        let asked = match go {
            Go::All => buf,
            Go::Short(n) => &buf[..n.min(buf.len())],
        };
        let result = self.inner.write(asked);
        let written = *result.as_ref().unwrap_or(&0);
        // Where it went, which for appends only the position after the write tells.
        let offset = match self.inner.stream_position() {
            Ok(end) => end.saturating_sub(written as u64),
            Err(_) => offset,
        };
        call.end(&op(offset, &asked[..written]), result.is_ok());
        result
    }
}

impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }

    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.inner.read_to_end(buf)
    }

    fn read_to_string(&mut self, buf: &mut String) -> io::Result<usize> {
        self.inner.read_to_string(buf)
    }
}

impl Write for File {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !watched() {
            return self.inner.write(buf);
        }
        self.write_watched(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for File {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// `std::io::copy` into a file, from the position of each.
pub fn copy_contents(from: &mut fs::File, to: &mut File) -> io::Result<u64> {
    if !watched() {
        // The system copies between two files without the bytes passing through here.
        return io::copy(from, &mut to.inner);
    }
    let mut buf = vec![0u8; 64 * 1024];
    let mut copied = 0;
    loop {
        match from.read(&mut buf) {
            Ok(0) => return Ok(copied),
            Ok(n) => {
                to.write_all(&buf[..n])?;
                copied += n as u64;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

/// `std::fs::OpenOptions`.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    options: fs::OpenOptions,
    create: bool,
    truncate: bool,
    append: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenOptions {
    pub fn new() -> Self {
        Self {
            options: fs::OpenOptions::new(),
            create: false,
            truncate: false,
            append: false,
        }
    }

    pub fn read(&mut self, read: bool) -> &mut Self {
        self.options.read(read);
        self
    }

    pub fn write(&mut self, write: bool) -> &mut Self {
        self.options.write(write);
        self
    }

    pub fn append(&mut self, append: bool) -> &mut Self {
        self.options.append(append);
        self.append = append;
        self
    }

    pub fn create(&mut self, create: bool) -> &mut Self {
        self.options.create(create);
        self.create |= create;
        self
    }

    pub fn create_new(&mut self, create_new: bool) -> &mut Self {
        self.options.create_new(create_new);
        self.create |= create_new;
        self
    }

    pub fn truncate(&mut self, truncate: bool) -> &mut Self {
        self.options.truncate(truncate);
        self.truncate = truncate;
        self
    }

    /// `OpenOptionsExt::mode`.
    #[cfg(unix)]
    pub fn mode(&mut self, mode: u32) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::mode(&mut self.options, mode);
        self
    }

    pub fn open(&self, path: impl AsRef<Path>) -> io::Result<File> {
        let path = path.as_ref();
        let file = |inner| File {
            inner,
            path: path.to_path_buf(),
            append: self.append,
        };
        if !watched() || !(self.create || self.truncate) {
            return self.options.open(path).map(file);
        }
        let absolute = absolute(path);
        match fs::metadata(path) {
            Err(err) if self.create && err.kind() == io::ErrorKind::NotFound => {
                let op = |file| Op::Create {
                    path: &absolute,
                    file,
                };
                let (call, _) = Call::begin(&[&absolute], &op(None))?;
                let opened = self.options.open(path);
                let id = opened
                    .as_ref()
                    .ok()
                    .and_then(|f| f.metadata().ok())
                    .map(|metadata| FileId::of(&metadata));
                call.end(&op(id), opened.is_ok());
                opened.map(file)
            }
            Ok(metadata) if self.truncate && metadata.is_file() => {
                let op = Op::SetLen {
                    path: &absolute,
                    file: FileId::of(&metadata),
                    len: 0,
                };
                report(&[&absolute], op, || self.options.open(path).map(file))
            }
            _ => self.options.open(path).map(file),
        }
    }
}

pub fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    let (from, to) = (from.as_ref(), to.as_ref());
    if !watched() {
        return fs::rename(from, to);
    }
    let (from, to) = (absolute(from), absolute(to));
    let op = Op::Rename {
        from: &from,
        to: &to,
    };
    report(&[&from, &to], op, || fs::rename(&from, &to))
}

pub fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    if !watched() {
        return fs::remove_file(path);
    }
    let path = absolute(path);
    report(&[&path], Op::Remove { path: &path }, || {
        fs::remove_file(&path)
    })
}

pub fn remove_dir(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    if !watched() {
        return fs::remove_dir(path);
    }
    let path = absolute(path);
    report(&[&path], Op::Rmdir { path: &path }, || {
        fs::remove_dir(&path)
    })
}

pub fn remove_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    if !watched() {
        return fs::remove_dir_all(path);
    }
    // One by one, so that each removal is seen. A link is removed, not what it names.
    if !fs::symlink_metadata(path)?.is_dir() {
        return remove_file(path);
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_dir_all(entry.path())?;
        } else {
            remove_file(entry.path())?;
        }
    }
    remove_dir(path)
}

pub fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
    DirBuilder::new().create(path)
}

/// Syncs the directory, which makes the names in it durable. Only Unix can.
pub fn sync_dir(dir: impl AsRef<Path>) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// `std::fs::DirBuilder`.
#[derive(Debug, Clone, Default)]
pub struct DirBuilder {
    recursive: bool,
    #[cfg(unix)]
    mode: Option<u32>,
}

impl DirBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recursive(&mut self, recursive: bool) -> &mut Self {
        self.recursive = recursive;
        self
    }

    /// `DirBuilderExt::mode`.
    #[cfg(unix)]
    pub fn mode(&mut self, mode: u32) -> &mut Self {
        self.mode = Some(mode);
        self
    }

    fn std(&self, recursive: bool) -> fs::DirBuilder {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(recursive);
        #[cfg(unix)]
        if let Some(mode) = self.mode {
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, mode);
        }
        builder
    }

    pub fn create(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let path = path.as_ref();
        if !watched() {
            return self.std(self.recursive).create(path);
        }
        if !self.recursive {
            return self.create_one(path);
        }
        // One by one, so that each new directory is seen.
        let missing: Vec<&Path> = path
            .ancestors()
            .take_while(|dir| !dir.as_os_str().is_empty() && !dir.is_dir())
            .collect();
        for dir in missing.into_iter().rev() {
            match self.create_one(dir) {
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => {}
                made => made?,
            }
        }
        Ok(())
    }

    fn create_one(&self, path: &Path) -> io::Result<()> {
        let path = absolute(path);
        report(&[&path], Op::Mkdir { path: &path }, || {
            self.std(false).create(&path)
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Writes down what it is told, and refuses what `refuse` names.
    #[derive(Default)]
    struct Log {
        lines: Mutex<Vec<String>>,
        refuse: Mutex<Option<&'static str>>,
        short: Mutex<Option<usize>>,
        ids: Mutex<Vec<FileId>>,
    }

    impl Log {
        fn take(&self) -> Vec<String> {
            std::mem::take(&mut self.lines.lock().unwrap())
        }

        fn id(&self, id: FileId) -> usize {
            let mut ids = self.ids.lock().unwrap();
            ids.iter()
                .position(|known| *known == id)
                .unwrap_or_else(|| {
                    ids.push(id);
                    ids.len() - 1
                })
        }
    }

    fn name(path: &Path) -> String {
        path.file_name().unwrap().to_string_lossy().into_owned()
    }

    impl DiskObserver for Log {
        fn before(&self, _: u64, op: &Op<'_>) -> io::Result<Go> {
            let what = match op {
                Op::Write { .. } => "write",
                Op::Sync { .. } => "sync",
                Op::Rename { .. } => "rename",
                Op::Create { .. } => "create",
                _ => "",
            };
            if *self.refuse.lock().unwrap() == Some(what) {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            Ok(match (what, self.short.lock().unwrap().take()) {
                ("write", Some(n)) => Go::Short(n),
                _ => Go::All,
            })
        }

        fn after(&self, _: u64, op: &Op<'_>, ok: bool) {
            let line = match *op {
                Op::Create { path, file } => {
                    format!("create {} {:?}", name(path), file.map(|id| self.id(id)))
                }
                Op::Write {
                    path,
                    file,
                    offset,
                    data,
                } => format!(
                    "write {} {} @{offset} {:?}",
                    name(path),
                    self.id(file),
                    String::from_utf8_lossy(data)
                ),
                Op::SetLen { path, file, len } => {
                    format!("len {} {} {len}", name(path), self.id(file))
                }
                Op::Sync {
                    path,
                    file,
                    data_only,
                } => format!(
                    "{} {} {}",
                    if data_only { "fdatasync" } else { "fsync" },
                    name(path),
                    self.id(file)
                ),
                Op::SyncDir { path } => format!("syncdir {}", name(path)),
                Op::Rename { from, to } => format!("rename {} {}", name(from), name(to)),
                Op::Remove { path } => format!("remove {}", name(path)),
                Op::Mkdir { path } => format!("mkdir {}", name(path)),
                Op::Rmdir { path } => format!("rmdir {}", name(path)),
            };
            let failed = if ok { "" } else { " failed" };
            self.lines.lock().unwrap().push(format!("{line}{failed}"));
        }
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("rustsql_disk_{tag}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(fs::canonicalize(dir).unwrap())
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn each_change_below_the_directory_is_reported_until_the_guard_is_dropped() {
        let dir = Dir::new("ops");
        let other = Dir::new("other");
        let log = Arc::new(Log::default());
        let observing = observe(&dir.0, log.clone()).unwrap();

        let a = dir.0.join("a");
        let mut file = File::create(&a).unwrap();
        file.write_all(b"hello").unwrap();
        file.sync_data().unwrap();
        file.set_len(3).unwrap();
        file.sync_all().unwrap();
        // A handle keeps its file under another name, and after its name is gone.
        rename(&a, dir.0.join("b")).unwrap();
        file.write_all(b"!").unwrap();
        sync_dir(&dir.0).unwrap();
        remove_file(dir.0.join("b")).unwrap();
        file.write_all(b"?").unwrap();
        DirBuilder::new()
            .recursive(true)
            .create(dir.0.join("x/y"))
            .unwrap();
        fs::write(dir.0.join("x/y/unseen"), b"").unwrap();
        remove_dir_all(dir.0.join("x")).unwrap();
        // Not below the directory.
        File::create(other.0.join("c"))
            .unwrap()
            .write_all(b"c")
            .unwrap();
        // Reading changes nothing.
        File::create(dir.0.join("d")).unwrap();
        log.lines.lock().unwrap().pop();
        let mut read = String::new();
        File::open(dir.0.join("d"))
            .unwrap()
            .read_to_string(&mut read)
            .unwrap();

        assert_eq!(
            log.take(),
            [
                "create a Some(0)",
                "write a 0 @0 \"hello\"",
                "fdatasync a 0",
                "len a 0 3",
                "fsync a 0",
                "rename a b",
                // The position stays where it was when the file was cut.
                "write a 0 @5 \"!\"",
                &format!("syncdir {}", name(&dir.0)),
                "remove b",
                "write a 0 @6 \"?\"",
                "mkdir x",
                "mkdir y",
                "remove unseen",
                "rmdir y",
                "rmdir x",
            ]
        );
        drop(observing);
        File::create(dir.0.join("e")).unwrap();
        assert_eq!(log.take(), Vec::<String>::new());
    }

    #[test]
    fn appends_and_emptying_opens_say_where_they_write() {
        let dir = Dir::new("append");
        let path = dir.0.join("h");
        fs::write(&path, b"abc").unwrap();
        let log = Arc::new(Log::default());
        let _observing = observe(&dir.0, log.clone()).unwrap();
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .unwrap()
            .write_all(b"de")
            .unwrap();
        File::create(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"");
        assert_eq!(log.take(), ["write h 0 @3 \"de\"", "len h 0 0"]);
    }

    #[test]
    fn an_observer_can_refuse_an_operation_or_cut_a_write_short() {
        let dir = Dir::new("refuse");
        let log = Arc::new(Log::default());
        let _observing = observe(&dir.0, log.clone()).unwrap();
        let path = dir.0.join("f");
        let mut file = File::create(&path).unwrap();
        log.take();

        *log.short.lock().unwrap() = Some(2);
        assert_eq!(file.write(b"abcd").unwrap(), 2);
        *log.refuse.lock().unwrap() = Some("write");
        let err = file.write_all(b"cd").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        *log.refuse.lock().unwrap() = Some("sync");
        assert!(file.sync_data().is_err());
        *log.refuse.lock().unwrap() = Some("rename");
        assert!(rename(&path, dir.0.join("g")).is_err());
        *log.refuse.lock().unwrap() = Some("create");
        assert!(File::create(dir.0.join("g")).is_err());

        assert_eq!(fs::read(&path).unwrap(), b"ab");
        assert!(path.exists() && !dir.0.join("g").exists());
        assert_eq!(
            log.take(),
            [
                "write f 0 @0 \"ab\"",
                "write f 0 @2 \"cd\" failed",
                "fdatasync f 0 failed",
                "rename f g failed",
                "create g None failed",
            ]
        );
    }
}
