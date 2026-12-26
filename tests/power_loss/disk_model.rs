//! What a power cut may leave of the files below a directory. It knows nothing of databases.
//!
//! A [`Recorder`] observes `rustsql::storage::disk` and writes down every operation in order. A
//! [`Replay`] walks the recording to a cut point, keeping apart what is durable there and what is
//! not, and [`Replay::image`] builds one directory that a disk could hold after the cut.
//!
//! The rules:
//! - A write or `set_len` is durable once a sync of the file, which started after it had ended,
//!   has ended. Until then each sector (or page) of it can be old, new or any version in between,
//!   each on its own, and the length can be any between the old and the new one; what was never
//!   written reads as zeros.
//! - Create, rename, unlink, mkdir and rmdir are durable once a sync of the parent directory,
//!   which started after it had ended, has ended. A sync of the file does not count. Until then
//!   each may have happened or not: [`Rule::Ordered`] keeps a prefix of the operations of each
//!   directory, like the journal of ext4 or XFS, [`Rule::Any`] any subset, as POSIX allows. A
//!   rename is atomic.
//! - What was there before the recording is durable.
//! - An operation that has not ended at the cut may have happened in part; a sync that has not
//!   ended made nothing durable.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustsql::storage::disk::{self, DiskObserver, FileId, Go, Observing, Op};

pub type NodeId = usize;
const ROOT: NodeId = 0;
const SECTOR: usize = 512;

/// One recorded operation. Files and directories are named by node, so that a file keeps its
/// identity when it is renamed; `path` is what it was called at that moment, below the root.
#[derive(Debug, Clone)]
pub enum Action {
    Create {
        dir: NodeId,
        name: String,
        node: NodeId,
    },
    Write {
        node: NodeId,
        path: String,
        offset: u64,
        data: Arc<[u8]>,
    },
    SetLen {
        node: NodeId,
        path: String,
        len: u64,
    },
    Sync {
        node: NodeId,
        path: String,
        data_only: bool,
    },
    SyncDir {
        dir: NodeId,
        path: String,
    },
    Rename {
        from: (NodeId, String),
        to: (NodeId, String),
        node: NodeId,
    },
    Remove {
        dir: NodeId,
        name: String,
        node: NodeId,
    },
    Mkdir {
        dir: NodeId,
        name: String,
        node: NodeId,
    },
}

#[derive(Debug, Clone)]
pub enum Event {
    Start {
        seq: u64,
        action: Action,
    },
    /// `written` is how much of a write was done.
    End {
        seq: u64,
        ok: bool,
        written: usize,
    },
    /// The workload is about to do a step.
    Begin(usize),
    /// The step was confirmed to the client.
    Confirm(usize),
}

impl Event {
    /// Whether the operation is one around which the disk changes what it keeps.
    pub fn is_barrier(&self) -> bool {
        matches!(
            self,
            Event::Start {
                action: Action::Create { .. }
                    | Action::Sync { .. }
                    | Action::SyncDir { .. }
                    | Action::Rename { .. }
                    | Action::Remove { .. }
                    | Action::Mkdir { .. },
                ..
            }
        )
    }
}

/// The bytes of a file, with their hash so that equal images are found without reading them
/// again.
#[derive(Debug, Clone)]
pub struct Content {
    bytes: Arc<Vec<u8>>,
    hash: u64,
}

impl Content {
    fn new(bytes: Arc<Vec<u8>>) -> Self {
        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        Content {
            hash: hasher.finish(),
            bytes,
        }
    }
}

impl Default for Content {
    fn default() -> Self {
        Content::new(Arc::default())
    }
}

impl std::ops::Deref for Content {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.bytes
    }
}

impl PartialEq for Content {
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash && self.bytes == other.bytes
    }
}

impl Eq for Content {}

impl Hash for Content {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.hash.hash(state);
    }
}

#[derive(Debug, Clone)]
enum Node {
    File(Content),
    Dir(BTreeMap<String, NodeId>),
}

/// A directory tree, all of it durable.
#[derive(Debug, Clone, Default)]
pub struct Tree {
    nodes: Vec<Node>,
}

impl Tree {
    fn read(dir: &Path, ids: &mut HashMap<FileId, NodeId>) -> io::Result<Self> {
        let mut tree = Tree {
            nodes: vec![Node::Dir(BTreeMap::new())],
        };
        tree.read_into(dir, ROOT, ids)?;
        Ok(tree)
    }

    fn read_into(
        &mut self,
        dir: &Path,
        node: NodeId,
        ids: &mut HashMap<FileId, NodeId>,
    ) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let metadata = entry.metadata()?;
            let child = self.nodes.len();
            if metadata.is_dir() {
                self.nodes.push(Node::Dir(BTreeMap::new()));
                self.read_into(&entry.path(), child, ids)?;
            } else {
                let content = Content::new(Arc::new(fs::read(entry.path())?));
                self.nodes.push(Node::File(content));
                ids.insert(FileId::of(&metadata), child);
            }
            match &mut self.nodes[node] {
                Node::Dir(entries) => entries.insert(name, child),
                Node::File(_) => unreachable!("read into a file"),
            };
        }
        Ok(())
    }

    fn child(&self, dir: NodeId, name: &str) -> Option<NodeId> {
        match self.nodes.get(dir)? {
            Node::Dir(entries) => entries.get(name).copied(),
            Node::File(_) => None,
        }
    }

    fn entries(&mut self, dir: NodeId) -> &mut BTreeMap<String, NodeId> {
        match &mut self.nodes[dir] {
            Node::Dir(entries) => entries,
            Node::File(_) => unreachable!("a file has no entries"),
        }
    }
}

struct Recording {
    root: PathBuf,
    initial: Tree,
    events: Vec<Event>,
    /// The names as the running program sees them.
    live: Tree,
    ids: HashMap<FileId, NodeId>,
    started: HashMap<u64, Action>,
    /// What the recorder could not understand; a recording with any is useless.
    errors: Vec<String>,
    active: bool,
}

/// Observes a directory and writes down what happens below it.
pub struct Recorder {
    recording: Mutex<Recording>,
    sync_delay_us: AtomicU64,
}

impl Recorder {
    /// Starts to record what happens below `root`, which has to exist and be canonical. What is
    /// there now counts as durable. Nothing may write there while this is called.
    pub fn start(root: &Path) -> (Arc<Recorder>, Observing) {
        let recorder = Arc::new(Recorder::new(root));
        let observing = disk::observe(root, recorder.clone()).expect("observe the directory");
        (recorder, observing)
    }

    fn new(root: &Path) -> Self {
        let mut ids = HashMap::new();
        let initial = Tree::read(root, &mut ids).expect("read the directory");
        Recorder {
            recording: Mutex::new(Recording {
                root: root.to_path_buf(),
                live: initial.clone(),
                initial,
                events: Vec::new(),
                ids,
                started: HashMap::new(),
                errors: Vec::new(),
                active: true,
            }),
            sync_delay_us: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Recording> {
        self.recording
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes each sync of a file take at least `delay` from now on.
    pub fn slow_syncs(&self, delay: Duration) {
        self.sync_delay_us
            .store(delay.as_micros() as u64, Ordering::Relaxed);
    }

    /// The workload is about to do step `step`.
    pub fn begin(&self, step: usize) {
        self.lock().events.push(Event::Begin(step));
    }

    /// Step `step` was confirmed.
    pub fn confirm(&self, step: usize) {
        self.lock().events.push(Event::Confirm(step));
    }

    /// Ends the recording and returns what was written down.
    pub fn finish(&self) -> Recorded {
        let mut recording = self.lock();
        recording.active = false;
        assert!(
            recording.errors.is_empty(),
            "the recording is incomplete: {:?}",
            recording.errors
        );
        Recorded {
            initial: recording.initial.clone(),
            events: std::mem::take(&mut recording.events),
        }
    }
}

impl Recording {
    /// The directory and name of `path`.
    fn entry(&self, path: &Path) -> Option<(NodeId, String)> {
        let below = path.strip_prefix(&self.root).ok()?;
        let mut names: Vec<String> = below
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let name = names.pop()?;
        let dir = names
            .iter()
            .try_fold(ROOT, |dir, name| self.live.child(dir, name))?;
        Some((dir, name))
    }

    fn dir(&self, path: &Path) -> Option<NodeId> {
        if path == self.root {
            return Some(ROOT);
        }
        let (dir, name) = self.entry(path)?;
        self.live.child(dir, &name)
    }

    /// What `node` is called now, or `?` if it has no name any more.
    fn name_of(&self, node: NodeId) -> String {
        fn find(tree: &Tree, dir: NodeId, node: NodeId) -> Option<String> {
            let Node::Dir(entries) = &tree.nodes[dir] else {
                return None;
            };
            entries.iter().find_map(|(name, child)| {
                if *child == node {
                    Some(name.clone())
                } else {
                    find(tree, *child, node).map(|below| format!("{name}/{below}"))
                }
            })
        }
        if node == ROOT {
            return ".".to_owned();
        }
        find(&self.live, ROOT, node).unwrap_or_else(|| "?".to_owned())
    }

    fn new_node(&mut self, node: Node) -> NodeId {
        self.live.nodes.push(node);
        self.live.nodes.len() - 1
    }

    fn action(&mut self, op: &Op<'_>) -> Option<Action> {
        let node_of = |recording: &Self, id: &FileId| recording.ids.get(id).copied();
        Some(match *op {
            Op::Create { path, .. } => {
                let (dir, name) = self.entry(path)?;
                let node = self.new_node(Node::File(Content::default()));
                Action::Create { dir, name, node }
            }
            Op::Write {
                file, offset, data, ..
            } => {
                let node = node_of(self, &file)?;
                Action::Write {
                    node,
                    path: self.name_of(node),
                    offset,
                    data: data.into(),
                }
            }
            Op::SetLen { file, len, .. } => {
                let node = node_of(self, &file)?;
                Action::SetLen {
                    node,
                    path: self.name_of(node),
                    len,
                }
            }
            Op::Sync {
                file, data_only, ..
            } => {
                let node = node_of(self, &file)?;
                Action::Sync {
                    node,
                    path: self.name_of(node),
                    data_only,
                }
            }
            Op::SyncDir { path } => {
                // A directory above the root is not recorded: the root itself is durable.
                let dir = self.dir(path)?;
                Action::SyncDir {
                    dir,
                    path: self.name_of(dir),
                }
            }
            Op::Rename { from, to } => {
                let from = self.entry(from)?;
                let to = self.entry(to)?;
                let node = self.live.child(from.0, &from.1)?;
                Action::Rename { from, to, node }
            }
            Op::Remove { path } | Op::Rmdir { path } => {
                let (dir, name) = self.entry(path)?;
                let node = self.live.child(dir, &name)?;
                Action::Remove { dir, name, node }
            }
            Op::Mkdir { path } => {
                let (dir, name) = self.entry(path)?;
                let node = self.new_node(Node::Dir(BTreeMap::new()));
                Action::Mkdir { dir, name, node }
            }
        })
    }

    /// Keeps the names of the running program up to date.
    fn apply_live(&mut self, action: &Action) {
        match action {
            Action::Create { dir, name, node } | Action::Mkdir { dir, name, node } => {
                self.live.entries(*dir).insert(name.clone(), *node);
            }
            Action::Rename { from, to, node } => {
                self.live.entries(from.0).remove(&from.1);
                self.live.entries(to.0).insert(to.1.clone(), *node);
            }
            Action::Remove { dir, name, .. } => {
                self.live.entries(*dir).remove(name);
            }
            _ => {}
        }
    }
}

impl DiskObserver for Recorder {
    fn before(&self, seq: u64, op: &Op<'_>) -> io::Result<Go> {
        let mut recording = self.lock();
        if recording.active {
            match recording.action(op) {
                Some(action) => {
                    recording.started.insert(seq, action.clone());
                    recording.events.push(Event::Start { seq, action });
                }
                // Removing what is not there fails and changes nothing.
                None if matches!(op, Op::Remove { .. } | Op::Rmdir { .. } | Op::Rename { .. }) => {}
                None => recording.errors.push(format!("unknown file: {op:?}")),
            }
        }
        drop(recording);
        let delay = self.sync_delay_us.load(Ordering::Relaxed);
        if delay > 0 && matches!(op, Op::Sync { .. }) {
            std::thread::sleep(Duration::from_micros(delay));
        }
        Ok(Go::All)
    }

    fn after(&self, seq: u64, op: &Op<'_>, ok: bool) {
        let mut recording = self.lock();
        let Some(action) = recording.started.remove(&seq) else {
            return;
        };
        if !recording.active {
            return;
        }
        let mut written = 0;
        match (op, &action) {
            (Op::Write { data, .. }, _) if ok => written = data.len(),
            (Op::Create { file: Some(id), .. }, Action::Create { node, .. }) if ok => {
                recording.ids.insert(*id, *node);
            }
            _ => {}
        }
        if ok {
            recording.apply_live(&action);
        }
        recording.events.push(Event::End { seq, ok, written });
    }
}

/// A finished recording.
#[derive(Debug, Clone)]
pub struct Recorded {
    initial: Tree,
    pub events: Vec<Event>,
}

impl Recorded {
    /// The operations before `position`, at most `last` of them, one line each.
    pub fn describe(&self, position: usize, last: usize) -> String {
        let mut lines = Vec::new();
        let mut ended = BTreeSet::new();
        for (index, event) in self.events[..position].iter().enumerate().rev() {
            let line = match event {
                Event::Start { seq, action } => {
                    let open = if ended.contains(seq) {
                        ""
                    } else {
                        "  (in flight)"
                    };
                    format!("    {index}: {}{open}", action.describe())
                }
                Event::End { seq, ok, .. } => {
                    ended.insert(*seq);
                    match ok {
                        true => continue,
                        false => format!("    {index}: the last one failed"),
                    }
                }
                Event::Begin(step) => format!("    {index}: step {step} begins"),
                Event::Confirm(step) => format!("    {index}: step {step} is confirmed"),
            };
            lines.push(line);
            if lines.len() == last {
                break;
            }
        }
        lines.reverse();
        lines.join("\n")
    }
}

impl Action {
    pub fn describe(&self) -> String {
        match self {
            Action::Create { name, .. } => format!("create {name}"),
            Action::Write {
                path, offset, data, ..
            } => format!("write {path} @{offset} +{}", data.len()),
            Action::SetLen { path, len, .. } => format!("set_len {path} {len}"),
            Action::Sync {
                path, data_only, ..
            } => {
                let call = if *data_only { "fdatasync" } else { "fsync" };
                format!("{call} {path}")
            }
            Action::SyncDir { path, .. } => format!("sync_dir {path}"),
            Action::Rename { from, to, .. } => format!("rename {} {}", from.1, to.1),
            Action::Remove { name, .. } => format!("remove {name}"),
            Action::Mkdir { name, .. } => format!("mkdir {name}"),
        }
    }
}

/// A sync, as given to the filter of [`Replay::forget_syncs`].
#[derive(Debug)]
#[allow(dead_code)]
pub struct SyncInfo<'a> {
    /// What the file or directory (`.` is the root) was called.
    pub path: &'a str,
    pub dir: bool,
    pub data_only: bool,
    /// Renames within this directory that the sync would make durable, as (from, to).
    pub renames: Vec<(String, String)>,
}

pub type Forget = dyn Fn(&SyncInfo<'_>) -> bool + Send + Sync;

#[derive(Debug, Clone)]
enum Change {
    Write { offset: usize, data: Arc<[u8]> },
    SetLen(usize),
}

#[derive(Debug, Clone)]
enum Name {
    Set(String, NodeId),
    Unset(String, NodeId),
    Move(String, String, NodeId),
}

#[derive(Debug, Clone)]
struct NameChange {
    order: usize,
    name: Name,
    /// Which rename from one directory to another this is half of.
    pair: Option<usize>,
}

#[derive(Debug, Clone, Default)]
struct FileState {
    durable: Content,
    pending: Vec<(usize, Change)>,
}

#[derive(Debug, Clone, Default)]
struct DirState {
    durable: BTreeMap<String, NodeId>,
    pending: Vec<NameChange>,
}

#[derive(Debug, Clone, Default)]
struct State {
    files: BTreeMap<NodeId, FileState>,
    dirs: BTreeMap<NodeId, DirState>,
}

/// Which name operations of a directory can survive on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    Ordered,
    Any,
}

pub const RULES: [Rule; 2] = [Rule::Ordered, Rule::Any];

/// Which of what is not durable is in an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pattern {
    Nothing,
    All,
    Newest,
    AllButOldest,
    /// Names and lengths, no data.
    Metadata,
    /// Data within the old lengths, no names and no lengths.
    Data,
    Random512,
    Random4096,
    Torn,
}

pub const PATTERNS: [Pattern; 9] = [
    Pattern::Nothing,
    Pattern::All,
    Pattern::Newest,
    Pattern::AllButOldest,
    Pattern::Metadata,
    Pattern::Data,
    Pattern::Random512,
    Pattern::Random4096,
    Pattern::Torn,
];

/// A small seeded generator (SplitMix64).
#[derive(Debug, Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n`, which is not 0.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// One directory as a cut may leave it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Image {
    /// Paths below the root; `None` is a directory. A directory comes before what is in it.
    pub entries: BTreeMap<String, Option<Content>>,
    /// Something that was not durable is missing from it.
    pub dropped: bool,
    /// Some write is there in part.
    pub torn: bool,
}

impl Image {
    /// Tells images with other files or contents apart.
    pub fn digest(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.entries.hash(&mut hasher);
        hasher.finish()
    }

    pub fn file(&self, path: &str) -> Option<&[u8]> {
        Some(self.entries.get(path)?.as_ref()?.as_slice())
    }

    /// Makes `dir` hold exactly this image.
    pub fn write_to(&self, dir: &Path) -> io::Result<()> {
        match fs::remove_dir_all(dir) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        fs::create_dir_all(dir)?;
        for (path, content) in &self.entries {
            match content {
                Some(content) => fs::write(dir.join(path), content.as_slice())?,
                None => fs::create_dir(dir.join(path))?,
            }
        }
        Ok(())
    }
}

/// The state of the disk at a place in a recording.
pub struct Replay<'a> {
    recorded: &'a Recorded,
    position: usize,
    state: State,
    /// Operations that started and have not ended: seq to the index of the start.
    in_flight: BTreeMap<u64, usize>,
    forget: Option<Arc<Forget>>,
    /// How many syncs were treated as never called.
    pub forgotten: usize,
}

impl<'a> Replay<'a> {
    pub fn new(recorded: &'a Recorded) -> Self {
        let mut state = State::default();
        for (node, content) in recorded.initial.nodes.iter().enumerate() {
            match content {
                Node::File(durable) => {
                    state.files.insert(
                        node,
                        FileState {
                            durable: durable.clone(),
                            pending: Vec::new(),
                        },
                    );
                }
                Node::Dir(entries) => {
                    state.dirs.insert(
                        node,
                        DirState {
                            durable: entries.clone(),
                            pending: Vec::new(),
                        },
                    );
                }
            }
        }
        Replay {
            recorded,
            position: 0,
            state,
            in_flight: BTreeMap::new(),
            forget: None,
            forgotten: 0,
        }
    }

    /// The syncs for which `filter` is true are treated as if they had never been called.
    pub fn forget_syncs(&mut self, filter: Arc<Forget>) {
        self.forget = Some(filter);
    }

    /// Takes in the events before `position`, which must not be before the last one asked for.
    pub fn advance_to(&mut self, position: usize) {
        assert!(position >= self.position, "a replay only goes forward");
        let recorded = self.recorded;
        for index in self.position..position {
            match &recorded.events[index] {
                Event::Start { seq, action } => {
                    self.in_flight.insert(*seq, index);
                    // The node exists from here on, though nothing names it yet.
                    match action {
                        Action::Create { node, .. } => {
                            self.state.files.entry(*node).or_default();
                        }
                        Action::Mkdir { node, .. } => {
                            self.state.dirs.entry(*node).or_default();
                        }
                        _ => {}
                    }
                }
                Event::End { seq, ok, written } => {
                    let Some(start) = self.in_flight.remove(seq) else {
                        continue;
                    };
                    let Event::Start { action, .. } = &recorded.events[start] else {
                        unreachable!("in flight is the index of a start");
                    };
                    if *ok {
                        self.apply(action, start, index, *written);
                    }
                }
                Event::Begin(_) | Event::Confirm(_) => {}
            }
        }
        self.position = position;
    }

    /// An operation that started at `start` has ended and has its place at `order`.
    fn apply(&mut self, action: &Action, start: usize, order: usize, written: usize) {
        match action {
            Action::Write {
                node, offset, data, ..
            } => {
                let data = if written == data.len() {
                    data.clone()
                } else {
                    data[..written].into()
                };
                let file = self.state.files.entry(*node).or_default();
                file.pending.push((
                    order,
                    Change::Write {
                        offset: *offset as usize,
                        data,
                    },
                ));
            }
            Action::SetLen { node, len, .. } => {
                let file = self.state.files.entry(*node).or_default();
                file.pending.push((order, Change::SetLen(*len as usize)));
            }
            Action::Sync {
                node,
                path,
                data_only,
            } => {
                let info = SyncInfo {
                    path,
                    dir: false,
                    data_only: *data_only,
                    renames: Vec::new(),
                };
                if self.forget.as_ref().is_some_and(|forget| forget(&info)) {
                    self.forgotten += 1;
                    return;
                }
                let file = self.state.files.entry(*node).or_default();
                let done = file.pending.partition_point(|(order, _)| *order < start);
                if done > 0 {
                    let mut content = file.durable.to_vec();
                    for (_, change) in file.pending.drain(..done) {
                        apply_change(&mut content, &change);
                    }
                    file.durable = Content::new(Arc::new(content));
                }
            }
            Action::SyncDir { dir, path } => self.sync_dir(*dir, path, start),
            Action::Create { dir, name, node } | Action::Mkdir { dir, name, node } => {
                self.name(*dir, order, Name::Set(name.clone(), *node), None);
            }
            Action::Remove { dir, name, node } => {
                self.name(*dir, order, Name::Unset(name.clone(), *node), None);
            }
            Action::Rename { from, to, node } => {
                if from.0 == to.0 {
                    let change = Name::Move(from.1.clone(), to.1.clone(), *node);
                    self.name(from.0, order, change, None);
                } else {
                    self.name(to.0, order, Name::Set(to.1.clone(), *node), Some(order));
                    self.name(
                        from.0,
                        order,
                        Name::Unset(from.1.clone(), *node),
                        Some(order),
                    );
                }
            }
        }
    }

    fn name(&mut self, dir: NodeId, order: usize, name: Name, pair: Option<usize>) {
        let dir = self.state.dirs.entry(dir).or_default();
        dir.pending.push(NameChange { order, name, pair });
    }

    fn sync_dir(&mut self, dir: NodeId, path: &str, start: usize) {
        let state = self.state.dirs.entry(dir).or_default();
        let done = state.pending.partition_point(|change| change.order < start);
        let info = SyncInfo {
            path,
            dir: true,
            data_only: false,
            renames: state.pending[..done]
                .iter()
                .filter_map(|change| match &change.name {
                    Name::Move(from, to, _) => Some((from.clone(), to.clone())),
                    _ => None,
                })
                .collect(),
        };
        if self.forget.as_ref().is_some_and(|forget| forget(&info)) {
            self.forgotten += 1;
            return;
        }
        let changes: Vec<NameChange> = state.pending.drain(..done).collect();
        for change in &changes {
            apply_name(&mut state.durable, &change.name);
        }
        // A rename into another directory: its new name is durable with either directory, the
        // end of the old one with its own.
        for change in changes {
            let (Some(pair), Name::Unset(..)) = (change.pair, &change.name) else {
                continue;
            };
            for other in self.state.dirs.values_mut() {
                if let Some(at) = other
                    .pending
                    .iter()
                    .position(|c| c.pair == Some(pair) && matches!(c.name, Name::Set(..)))
                {
                    let set = other.pending.remove(at);
                    apply_name(&mut other.durable, &set.name);
                }
            }
        }
    }

    /// The state with the operations that are in flight at the cut as the newest changes.
    fn with_in_flight(&self) -> State {
        let mut state = self.state.clone();
        let mut starts: Vec<usize> = self.in_flight.values().copied().collect();
        starts.sort_unstable();
        for start in starts {
            let Event::Start { action, .. } = &self.recorded.events[start] else {
                unreachable!("in flight is the index of a start");
            };
            let order = self.recorded.events.len() + start;
            match action {
                Action::Write {
                    node, offset, data, ..
                } => {
                    let change = Change::Write {
                        offset: *offset as usize,
                        data: data.clone(),
                    };
                    state
                        .files
                        .entry(*node)
                        .or_default()
                        .pending
                        .push((order, change));
                }
                Action::SetLen { node, len, .. } => {
                    let change = Change::SetLen(*len as usize);
                    state
                        .files
                        .entry(*node)
                        .or_default()
                        .pending
                        .push((order, change));
                }
                Action::Sync { .. } | Action::SyncDir { .. } => {}
                Action::Create { dir, name, node } | Action::Mkdir { dir, name, node } => {
                    state
                        .dirs
                        .entry(*dir)
                        .or_default()
                        .pending
                        .push(NameChange {
                            order,
                            name: Name::Set(name.clone(), *node),
                            pair: None,
                        });
                }
                Action::Remove { dir, name, node } => {
                    state
                        .dirs
                        .entry(*dir)
                        .or_default()
                        .pending
                        .push(NameChange {
                            order,
                            name: Name::Unset(name.clone(), *node),
                            pair: None,
                        });
                }
                Action::Rename { from, to, node } => {
                    let mut push = |dir: NodeId, name: Name, pair: Option<usize>| {
                        state.dirs.entry(dir).or_default().pending.push(NameChange {
                            order,
                            name,
                            pair,
                        });
                    };
                    if from.0 == to.0 {
                        push(
                            from.0,
                            Name::Move(from.1.clone(), to.1.clone(), *node),
                            None,
                        );
                    } else {
                        push(to.0, Name::Set(to.1.clone(), *node), Some(order));
                        push(from.0, Name::Unset(from.1.clone(), *node), Some(order));
                    }
                }
            }
        }
        state
    }

    /// One directory that a cut here may leave. `seed` matters for the random patterns and for
    /// writes of one sector that are torn.
    pub fn image(&self, pattern: Pattern, rule: Rule, seed: u64) -> Image {
        let state = self.with_in_flight();
        let mut rng = Rng(seed ^ (self.position as u64).wrapping_mul(0x2545_F491_4F6C_DD1D));
        let orders = || {
            let files = state.files.values().flat_map(|f| &f.pending);
            let names = state.dirs.values().flat_map(|d| &d.pending);
            files.map(|(order, _)| *order).chain(names.map(|c| c.order))
        };
        let oldest = orders().min().unwrap_or(0);
        let newest = orders().max().unwrap_or(0);
        let keeps = |order: usize| match pattern {
            Pattern::Nothing | Pattern::Data => false,
            Pattern::Newest => order == newest,
            Pattern::AllButOldest => order != oldest,
            Pattern::All | Pattern::Metadata | Pattern::Torn => true,
            Pattern::Random512 | Pattern::Random4096 => unreachable!("chosen at random"),
        };

        let mut image = Image::default();
        let names = choose_names(&state, pattern, rule, &keeps, &mut rng);
        image.dropped = state
            .dirs
            .iter()
            .any(|(node, dir)| names[node].iter().filter(|k| **k).count() < dir.pending.len());

        let mut contents = BTreeMap::new();
        for (node, file) in &state.files {
            let content = if file.pending.is_empty() {
                file.durable.clone()
            } else {
                Content::new(Arc::new(match pattern {
                    Pattern::Random512 => random_content(file, SECTOR, &mut rng, &mut image),
                    Pattern::Random4096 => random_content(file, 4096, &mut rng, &mut image),
                    _ => chosen_content(file, pattern, &keeps, &mut rng, &mut image),
                }))
            };
            contents.insert(*node, content);
        }

        let mut pending = vec![(String::new(), ROOT, 0)];
        while let Some((prefix, node, depth)) = pending.pop() {
            let Some(dir) = state.dirs.get(&node) else {
                continue;
            };
            let mut entries = dir.durable.clone();
            for (change, keep) in dir.pending.iter().zip(&names[&node]) {
                if *keep {
                    apply_name(&mut entries, &change.name);
                }
            }
            for (name, child) in entries {
                let path = format!("{prefix}{name}");
                if state.dirs.contains_key(&child) {
                    assert!(depth < 32, "directories within directories without end");
                    image.entries.insert(path.clone(), None);
                    pending.push((format!("{path}/"), child, depth + 1));
                } else {
                    let content = contents.get(&child).cloned().unwrap_or_default();
                    image.entries.insert(path, Some(content));
                }
            }
        }
        image
    }
}

/// For each directory, which of its pending operations happen.
fn choose_names(
    state: &State,
    pattern: Pattern,
    rule: Rule,
    keeps: &dyn Fn(usize) -> bool,
    rng: &mut Rng,
) -> BTreeMap<NodeId, Vec<bool>> {
    let random = matches!(pattern, Pattern::Random512 | Pattern::Random4096);
    let mut chosen: BTreeMap<NodeId, Vec<bool>> = BTreeMap::new();
    for (node, dir) in &state.dirs {
        let count = dir.pending.len();
        let keep = match (random, rule) {
            (true, Rule::Ordered) => {
                let prefix = rng.below(count + 1);
                (0..count).map(|i| i < prefix).collect()
            }
            (true, Rule::Any) => (0..count).map(|_| rng.next() & 1 == 1).collect(),
            (false, Rule::Any) => dir.pending.iter().map(|c| keeps(c.order)).collect(),
            (false, Rule::Ordered) => {
                let prefix = dir.pending.iter().take_while(|c| keeps(c.order)).count();
                (0..count).map(|i| i < prefix).collect()
            }
        };
        chosen.insert(*node, keep);
    }
    // The two halves of a rename that are both pending happen together.
    loop {
        let mut halves: BTreeMap<usize, Vec<(NodeId, usize)>> = BTreeMap::new();
        for (node, dir) in &state.dirs {
            for (i, change) in dir.pending.iter().enumerate() {
                if let Some(pair) = change.pair {
                    halves.entry(pair).or_default().push((*node, i));
                }
            }
        }
        let mut changed = false;
        for both in halves.values().filter(|both| both.len() == 2) {
            let [a, b] = [both[0], both[1]];
            if chosen[&a.0][a.1] == chosen[&b.0][b.1] {
                continue;
            }
            let on = if chosen[&a.0][a.1] { a } else { b };
            let list = chosen.get_mut(&on.0).expect("chosen for each directory");
            let end = match rule {
                Rule::Any => on.1 + 1,
                Rule::Ordered => list.len(),
            };
            list[on.1..end].fill(false);
            changed = true;
        }
        if !changed {
            return chosen;
        }
    }
}

fn apply_name(entries: &mut BTreeMap<String, NodeId>, name: &Name) {
    match name {
        Name::Set(name, node) => {
            entries.insert(name.clone(), *node);
        }
        Name::Unset(name, node) => {
            if entries.get(name) == Some(node) {
                entries.remove(name);
            }
        }
        Name::Move(from, to, node) => {
            if entries.get(from) == Some(node) {
                entries.remove(from);
            }
            entries.insert(to.clone(), *node);
        }
    }
}

fn apply_change(content: &mut Vec<u8>, change: &Change) {
    match change {
        Change::Write { offset, data } => {
            let end = offset + data.len();
            if content.len() < end {
                content.resize(end, 0);
            }
            content[*offset..end].copy_from_slice(data);
        }
        Change::SetLen(len) => content.resize(*len, 0),
    }
}

/// The content under a pattern that keeps or drops whole changes.
fn chosen_content(
    file: &FileState,
    pattern: Pattern,
    keeps: &dyn Fn(usize) -> bool,
    rng: &mut Rng,
    image: &mut Image,
) -> Vec<u8> {
    let mut content = file.durable.to_vec();
    for (order, change) in &file.pending {
        match (pattern, change) {
            (Pattern::Metadata, Change::Write { offset, data }) => {
                let end = offset + data.len();
                if content.len() < end {
                    content.resize(end, 0);
                }
                image.dropped = true;
            }
            (Pattern::Data, Change::Write { offset, data }) => {
                let end = (offset + data.len()).min(content.len());
                if *offset < end {
                    content[*offset..end].copy_from_slice(&data[..end - offset]);
                }
                image.dropped |= end < offset + data.len();
            }
            (Pattern::Torn, Change::Write { offset, data }) => {
                // The sector boundary next to the middle; a write within one sector is atomic.
                let middle = (offset + data.len() / 2) / SECTOR * SECTOR;
                if middle > *offset {
                    let part = Change::Write {
                        offset: *offset,
                        data: data[..middle - offset].into(),
                    };
                    apply_change(&mut content, &part);
                    image.torn = true;
                } else if rng.next() & 1 == 1 {
                    apply_change(&mut content, change);
                } else {
                    image.dropped = true;
                }
            }
            (_, change) if keeps(*order) => apply_change(&mut content, change),
            _ => image.dropped = true,
        }
    }
    content
}

/// Each unit of the file is one of the versions that it had, each unit on its own.
fn random_content(file: &FileState, unit: usize, rng: &mut Rng, image: &mut Image) -> Vec<u8> {
    let changes = &file.pending;
    let mut lengths = vec![file.durable.len()];
    for (_, change) in changes {
        let last = *lengths.last().expect("one length at least");
        lengths.push(match change {
            Change::Write { offset, data } => last.max(offset + data.len()),
            Change::SetLen(len) => *len,
        });
    }
    // Some length it had, or one on the way to the next.
    let version = rng.below(lengths.len());
    let mut len = lengths[version];
    if let Some(&next) = lengths.get(version + 1)
        && next > len
        && rng.below(3) == 0
    {
        len += rng.below(next - len + 1);
        if rng.next() & 1 == 1 {
            len = (len / unit * unit).max(lengths[version]);
        }
    }
    image.dropped |= version < changes.len();

    // The writes that touch each unit.
    let mut touched: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, (_, change)) in changes.iter().enumerate() {
        if let Change::Write { offset, data } = change {
            for index in offset / unit..(offset + data.len()).div_ceil(unit) {
                touched.entry(index).or_default().push(i);
            }
        }
    }
    // The truncations that the length knows of. What they cut away reads as zeros.
    let cuts: Vec<(usize, usize)> = (0..version)
        .filter_map(|i| match changes[i].1 {
            Change::SetLen(new) => Some((i, new)),
            Change::Write { .. } => None,
        })
        .collect();

    let mut content = file.durable.to_vec();
    for &(_, new) in &cuts {
        content.truncate(new);
    }
    content.resize(len, 0);
    for (index, writes) in touched {
        let start = index * unit;
        if start >= len {
            continue;
        }
        // No write from before a cut into this unit comes back.
        let cut = cuts.iter().rev().find(|(_, new)| *new < start + unit);
        let first = cut.map_or(0, |&(at, _)| writes.partition_point(|&i| i < at));
        let pick = first + rng.below(writes.len() - first + 1);
        image.dropped |= pick < writes.len();
        image.torn |= pick > 0 && pick < writes.len();

        let mut bytes = vec![0; unit];
        let durable = file.durable.len().min(start + unit);
        if start < durable {
            bytes[..durable - start].copy_from_slice(&file.durable[start..durable]);
        }
        let mut applied = writes[..pick].iter().peekable();
        for (i, (_, change)) in changes.iter().enumerate() {
            match change {
                Change::Write { offset, data } if applied.next_if_eq(&&i).is_some() => {
                    let from = (*offset).max(start);
                    let to = (offset + data.len()).min(start + unit);
                    bytes[from - start..to - start]
                        .copy_from_slice(&data[from - offset..to - offset]);
                }
                Change::SetLen(new) if i < version => {
                    bytes[new.saturating_sub(start).min(unit)..].fill(0);
                }
                _ => {}
            }
        }
        let end = (start + unit).min(len);
        content[start..end].copy_from_slice(&bytes[..end - start]);
    }
    // Torn also if some units of one write are new and others old.
    image.torn |= changes.iter().any(|(_, change)| match change {
        Change::Write { offset, data } => {
            let end = offset + data.len();
            let new = (offset / unit..end.div_ceil(unit))
                .filter(|index| {
                    let from = (index * unit).max(*offset);
                    let to = ((index + 1) * unit).min(end);
                    content.get(from..to) == Some(&data[from - offset..to - offset])
                })
                .count();
            new > 0 && new < end.div_ceil(unit) - offset / unit
        }
        Change::SetLen(_) => false,
    });
    content
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustsql::storage::disk::File;
    use std::io::{Seek, SeekFrom, Write};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    /// A directory with a file `old` of 4096 `o`, recorded from then on.
    struct Rig {
        root: PathBuf,
        recorder: Arc<Recorder>,
        _observing: Observing,
    }

    impl Rig {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "rustsql_disk_model_{}_{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            let root = fs::canonicalize(root).unwrap();
            fs::write(root.join("old"), [b'o'; 4096]).unwrap();
            let (recorder, observing) = Recorder::start(&root);
            Rig {
                root,
                recorder,
                _observing: observing,
            }
        }

        fn old(&self) -> File {
            File::options()
                .read(true)
                .write(true)
                .open(self.root.join("old"))
                .unwrap()
        }

        fn create(&self, name: &str) -> File {
            File::create_new(self.root.join(name)).unwrap()
        }

        fn sync_dir(&self) {
            disk::sync_dir(&self.root).unwrap();
        }

        /// Every image that a cut after all that was done can leave, with its pattern and rule.
        fn images(&self) -> Vec<(Pattern, Rule, Image)> {
            let recorded = self.recorder.finish();
            images(&recorded, recorded.events.len())
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn images(recorded: &Recorded, at: usize) -> Vec<(Pattern, Rule, Image)> {
        let mut replay = Replay::new(recorded);
        replay.advance_to(at);
        let mut images = Vec::new();
        for pattern in PATTERNS {
            for rule in RULES {
                for seed in 0..40 {
                    images.push((pattern, rule, replay.image(pattern, rule, seed)));
                }
            }
        }
        images
    }

    fn get(images: &[(Pattern, Rule, Image)], pattern: Pattern, rule: Rule) -> &Image {
        let found = images.iter().find(|i| i.0 == pattern && i.1 == rule);
        &found.expect("every pattern has an image").2
    }

    /// The first byte of each 512 byte sector.
    fn sectors(content: &[u8]) -> String {
        content
            .chunks(SECTOR)
            .map(|sector| {
                if sector[0] == 0 {
                    '0'
                } else {
                    sector[0] as char
                }
            })
            .collect()
    }

    #[test]
    fn a_name_is_lost_unless_its_directory_was_synced() {
        let rig = Rig::new();
        let mut file = rig.create("new");
        file.write_all(b"data").unwrap();
        file.sync_all().unwrap();
        let images = rig.images();
        assert_eq!(get(&images, Pattern::Nothing, Rule::Any).file("new"), None);
        // Once the name is there, so is the synced content.
        for (.., image) in &images {
            assert!(
                matches!(image.file("new"), None | Some(b"data")),
                "{image:?}"
            );
        }
        assert!(images.iter().any(|i| i.2.file("new").is_some()));

        let rig = Rig::new();
        let file = rig.create("new");
        rig.sync_dir();
        drop(file);
        for (.., image) in rig.images() {
            assert_eq!(image.file("new"), Some(&b""[..]));
        }
    }

    #[test]
    fn a_write_that_was_not_synced_can_be_lost() {
        let rig = Rig::new();
        let mut file = rig.old();
        file.write_all(&[b'a'; 512]).unwrap();
        file.sync_data().unwrap();
        file.write_all(&[b'b'; 512]).unwrap();
        let images = rig.images();
        let nothing = get(&images, Pattern::Nothing, Rule::Ordered);
        assert_eq!(sectors(nothing.file("old").unwrap()), "aooooooo");
        let all = get(&images, Pattern::All, Rule::Ordered);
        assert_eq!(sectors(all.file("old").unwrap()), "aboooooo");
        assert!(nothing.dropped && !all.dropped);
    }

    #[test]
    fn sectors_of_a_write_are_old_new_or_between_each_on_its_own() {
        let rig = Rig::new();
        let mut file = rig.old();
        file.write_all(&[b'a'; 1024]).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&[b'b'; 1024]).unwrap();
        let images = rig.images();
        let torn = get(&images, Pattern::Torn, Rule::Any);
        assert_eq!(sectors(torn.file("old").unwrap()), "booooooo");
        assert!(torn.torn);
        let seen: BTreeSet<String> = images
            .iter()
            .filter(|i| i.0 == Pattern::Random512)
            .map(|i| sectors(&i.2.file("old").unwrap()[..1024]))
            .collect();
        let all: BTreeSet<String> = ["o", "a", "b"]
            .iter()
            .flat_map(|x| ["o", "a", "b"].map(|y| format!("{x}{y}")))
            .collect();
        assert_eq!(seen, all);
        // A page of 4096 is one version as a whole.
        for (pattern, _, image) in &images {
            if *pattern == Pattern::Random4096 {
                let sectors = sectors(&image.file("old").unwrap()[..1024]);
                assert!(["oo", "aa", "bb"].contains(&sectors.as_str()), "{sectors}");
            }
        }
    }

    #[test]
    fn growth_that_was_not_synced_has_any_length_and_reads_as_zeros() {
        let rig = Rig::new();
        let mut file = rig.old();
        file.seek(SeekFrom::End(0)).unwrap();
        file.write_all(&[b'g'; 4096]).unwrap();
        let images = rig.images();
        let lengths: BTreeSet<usize> = images
            .iter()
            .map(|i| i.2.file("old").unwrap().len())
            .collect();
        assert!(lengths.contains(&4096) && lengths.contains(&8192));
        assert!(lengths.iter().any(|&len| len > 4096 && len < 8192));
        for (.., image) in &images {
            let content = image.file("old").unwrap();
            assert!(content[4096..].iter().all(|&b| b == 0 || b == b'g'));
        }
        let metadata = get(&images, Pattern::Metadata, Rule::Any);
        assert_eq!(sectors(metadata.file("old").unwrap()), "oooooooo00000000");
        let data = get(&images, Pattern::Data, Rule::Any);
        assert_eq!(data.file("old").unwrap().len(), 4096);
    }

    #[test]
    fn a_truncation_that_was_not_synced_can_be_lost() {
        let rig = Rig::new();
        rig.old().set_len(0).unwrap();
        let images = rig.images();
        assert_eq!(
            get(&images, Pattern::Nothing, Rule::Any).file("old"),
            Some(&[b'o'; 4096][..])
        );
        assert_eq!(
            get(&images, Pattern::All, Rule::Any).file("old"),
            Some(&b""[..])
        );

        // Behind a length that was set after the cut, what was cut away stays away.
        let rig = Rig::new();
        let mut file = rig.old();
        file.set_len(0).unwrap();
        file.write_all(&[b'n'; 512]).unwrap();
        for (.., image) in rig.images() {
            let content = sectors(image.file("old").unwrap());
            let want = ["oooooooo", "nooooooo", "", "n", "0"];
            assert!(want.contains(&content.as_str()), "{content}");
        }
    }

    #[test]
    fn a_rename_is_atomic_and_needs_a_sync_of_the_directory() {
        let rig = Rig::new();
        let mut file = rig.create("new");
        file.write_all(b"n").unwrap();
        file.sync_all().unwrap();
        rig.sync_dir();
        disk::rename(rig.root.join("new"), rig.root.join("old")).unwrap();
        let images = rig.images();
        for (.., image) in &images {
            let old = image.file("old").unwrap();
            match image.file("new") {
                Some(new) => assert_eq!((old.len(), new), (4096, &b"n"[..])),
                None => assert_eq!(old, b"n"),
            }
        }
        assert!(
            get(&images, Pattern::Nothing, Rule::Any)
                .file("new")
                .is_some()
        );
        assert!(get(&images, Pattern::All, Rule::Any).file("new").is_none());
    }

    #[test]
    fn a_sync_makes_durable_only_what_had_ended_before_it_started() {
        let rig = Rig::new();
        let file = rig.old();
        let id = FileId::of(&file.metadata().unwrap());
        let path = rig.root.join("old");
        let write = Op::Write {
            path: &path,
            file: id,
            offset: 0,
            data: &[b'w'; 512],
        };
        let sync = Op::Sync {
            path: &path,
            file: id,
            data_only: true,
        };
        // The write starts, the sync starts, the write ends, the sync ends.
        rig.recorder.before(1, &write).unwrap();
        rig.recorder.before(2, &sync).unwrap();
        rig.recorder.after(1, &write, true);
        rig.recorder.after(2, &sync, true);
        let images = rig.images();
        let nothing = get(&images, Pattern::Nothing, Rule::Any);
        assert_eq!(sectors(nothing.file("old").unwrap()), "oooooooo");
    }

    #[test]
    fn what_is_in_flight_may_be_there_and_a_sync_in_flight_does_nothing() {
        let rig = Rig::new();
        let mut file = rig.old();
        file.write_all(&[b'a'; 512]).unwrap();
        let id = FileId::of(&file.metadata().unwrap());
        let path = rig.root.join("old");
        let sync = Op::Sync {
            path: &path,
            file: id,
            data_only: true,
        };
        let write = Op::Write {
            path: &path,
            file: id,
            offset: 512,
            data: &[b'f'; 512],
        };
        rig.recorder.before(1, &sync).unwrap();
        rig.recorder.before(2, &write).unwrap();
        let images = rig.images();
        let nothing = get(&images, Pattern::Nothing, Rule::Any);
        assert_eq!(sectors(nothing.file("old").unwrap()), "oooooooo");
        let all = get(&images, Pattern::All, Rule::Any);
        assert_eq!(sectors(all.file("old").unwrap()), "afoooooo");
    }

    #[test]
    fn a_handle_keeps_its_file_when_that_is_renamed() {
        let rig = Rig::new();
        let mut file = rig.create("made");
        disk::rename(rig.root.join("made"), rig.root.join("moved")).unwrap();
        rig.sync_dir();
        file.write_all(b"after the rename").unwrap();
        file.sync_all().unwrap();
        for (.., image) in rig.images() {
            assert_eq!(image.file("moved"), Some(&b"after the rename"[..]));
            assert_eq!(image.file("made"), None);
        }
    }

    #[test]
    fn names_are_a_prefix_under_ordered_and_any_subset_under_any() {
        let rig = Rig::new();
        rig.create("first");
        rig.create("second");
        let images = rig.images();
        let seen = |rule| {
            images
                .iter()
                .filter(|i| i.1 == rule)
                .map(|i| (i.2.file("first").is_some(), i.2.file("second").is_some()))
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            seen(Rule::Ordered),
            BTreeSet::from([(false, false), (true, false), (true, true)])
        );
        assert_eq!(seen(Rule::Any).len(), 4);
    }

    #[test]
    fn a_lost_directory_loses_what_is_in_it() {
        let rig = Rig::new();
        disk::create_dir(rig.root.join("sub")).unwrap();
        let mut file = File::create_new(rig.root.join("sub/kept")).unwrap();
        file.write_all(b"k").unwrap();
        file.sync_all().unwrap();
        disk::sync_dir(rig.root.join("sub")).unwrap();
        let images = rig.images();
        let nothing = get(&images, Pattern::Nothing, Rule::Any);
        assert!(!nothing.entries.contains_key("sub") && !nothing.entries.contains_key("sub/kept"));
        for (.., image) in &images {
            assert_eq!(
                image.entries.contains_key("sub"),
                image.file("sub/kept") == Some(b"k"),
                "{image:?}"
            );
        }
    }

    #[test]
    fn a_rename_into_another_directory_is_durable_with_that_directory() {
        let rig = Rig::new();
        disk::create_dir(rig.root.join("stage")).unwrap();
        disk::create_dir(rig.root.join("target")).unwrap();
        rig.sync_dir();
        let mut file = File::create_new(rig.root.join("stage/f")).unwrap();
        file.write_all(b"f").unwrap();
        file.sync_all().unwrap();
        disk::sync_dir(rig.root.join("stage")).unwrap();
        disk::rename(rig.root.join("stage/f"), rig.root.join("target/f")).unwrap();
        // Before any sync: in one of the two, never both and never neither.
        let recorded = rig.recorder.finish();
        for (.., image) in images(&recorded, recorded.events.len()) {
            assert!(image.file("stage/f").is_some() != image.file("target/f").is_some());
        }
        drop(rig);

        let rig = Rig::new();
        disk::create_dir(rig.root.join("target")).unwrap();
        rig.create("f").sync_all().unwrap();
        rig.sync_dir();
        disk::rename(rig.root.join("f"), rig.root.join("target/f")).unwrap();
        disk::sync_dir(rig.root.join("target")).unwrap();
        for (.., image) in rig.images() {
            assert!(image.file("target/f").is_some(), "{image:?}");
        }
    }

    #[test]
    fn a_forgotten_sync_leaves_everything_pending() {
        let rig = Rig::new();
        let mut file = rig.create("new");
        file.write_all(b"x").unwrap();
        file.sync_all().unwrap();
        rig.sync_dir();
        let recorded = rig.recorder.finish();
        for forget_dir in [false, true] {
            let mut replay = Replay::new(&recorded);
            replay.forget_syncs(Arc::new(move |sync: &SyncInfo<'_>| {
                sync.dir == forget_dir && (sync.dir || sync.path == "new")
            }));
            replay.advance_to(recorded.events.len());
            assert_eq!(replay.forgotten, 1);
            let image = replay.image(Pattern::Nothing, Rule::Any, 0);
            let want = if forget_dir { None } else { Some(&b""[..]) };
            assert_eq!(image.file("new"), want);
        }
    }

    #[test]
    fn a_write_that_was_cut_short_is_recorded_as_it_was_done() {
        struct Short;
        impl DiskObserver for Short {
            fn before(&self, _: u64, op: &Op<'_>) -> io::Result<Go> {
                Ok(match op {
                    Op::Write { .. } => Go::Short(3),
                    _ => Go::All,
                })
            }
            fn after(&self, _: u64, _: &Op<'_>, _: bool) {}
        }
        let rig = Rig::new();
        let _short = disk::observe(&rig.root, Arc::new(Short)).unwrap();
        let mut file = rig.old();
        assert_eq!(file.write(b"abcdef").unwrap(), 3);
        file.sync_data().unwrap();
        for (.., image) in rig.images() {
            assert_eq!(&image.file("old").unwrap()[..4], b"abco");
        }
    }
}
