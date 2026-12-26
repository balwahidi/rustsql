//! Runs a workload, cuts its recording in many places and checks what each disk recovers to.
//! It knows nothing of SQL: a workload says what it wrote and how to read it back.
//!
//! # Adding a workload
//!
//! Fill in a [`Workload`] (in `workloads.rs`, or a file of your own next to it) and call
//! [`check`] with it from a `#[test]` in `tests/power_loss.rs`:
//!
//! - `setup` prepares the empty directory `root`. What it leaves counts as durable.
//! - `run` does the recorded work, through the code that writes with `rustsql::storage::disk`.
//!   Around each step whose outcome a client is told of, call [`Ledger::begin`] before and
//!   [`Ledger::confirm`] after, with what the step changed. What it changed is a list of facts
//!   ([`Change`]): any strings of your own, such as a row, a table definition, an account or a
//!   file in a backup. A step that rolls back changes nothing. Steps that run at the same time
//!   must not change the same facts. For one session of SQL, `sql::Steps` does all of this and
//!   finds the change itself.
//! - `recover` opens what a cut left under `root`, checks that it is consistent and returns the
//!   facts it holds; an `Err` is a failure. `sql::recover` does that for one data directory in
//!   `root/db`; add to its facts what else your workload writes.
//! - `go_on` writes once more to a recovered directory, given what `recover` found, and checks
//!   that all of it is still there after a reopen, telling the ledger as `run` does
//!   (`sql::go_on`).
//!
//! Confirmed steps must all be in what `recover` returns, a step in flight at the cut wholly or
//! not at all. Recovery and `go_on` are recorded and cut as well, for some of the disks.
//!
//! If files of the workload name other files by absolute path (a WAL archive setting does), set
//! `in_place`: the images are then built at `root` itself. What `recover` has to make besides the
//! image (a restore of a backup in it, say) goes beside `root`, in its parent.
//!
//! The normal run cannot afford all patterns at all cuts: [`Normal`] says how much of a workload
//! it checks. Nothing unsynced survives at each cut; the other patterns take turns, so that
//! neighbouring cuts have all of them between them.
//!
//! # Running
//!
//! `cargo test --test power_loss` checks each workload. A longer run:
//! `RUSTSQL_POWER_LOSS_CUTS=5000 cargo test --release --test power_loss -- --nocapture`, with
//! `RUSTSQL_POWER_LOSS_SEED` for other random choices. A failure says how to run that one cut
//! again, and keeps the disk that it failed on. A workload with threads does not record the
//! same twice, so there the kept disk is what to look at.
//! With `RUSTSQL_POWER_LOSS_COUNTS` a run prints what it checked.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::disk_model::{
    Event, Forget, Image, PATTERNS, Pattern, RULES, Recorded, Recorder, Replay, Rng, Rule,
};
use crate::sql::DATA_DIR;

/// What a database holds, as facts that each have a name.
pub type State = BTreeMap<String, String>;
/// Facts that a step set (`Some`) or removed (`None`).
pub type Change = Vec<(String, Option<String>)>;

pub fn difference(before: &State, after: &State) -> Change {
    let removed = before
        .keys()
        .filter(|key| !after.contains_key(*key))
        .map(|key| (key.clone(), None));
    let set = after
        .iter()
        .filter(|(key, value)| before.get(*key) != Some(value))
        .map(|(key, value)| (key.clone(), Some(value.clone())));
    removed.chain(set).collect()
}

fn apply(state: &mut State, change: &Change) {
    for (key, value) in change {
        match value {
            Some(value) => state.insert(key.clone(), value.clone()),
            None => state.remove(key),
        };
    }
}

/// What the client was told, next to what the disk was told.
pub struct Ledger {
    recorder: Option<Arc<Recorder>>,
    changes: Mutex<Vec<Change>>,
}

impl Ledger {
    fn new(recorder: Option<Arc<Recorder>>) -> Self {
        Ledger {
            recorder,
            changes: Mutex::default(),
        }
    }

    /// A step is about to be done. Returns its number for [`Ledger::confirm`].
    pub fn begin(&self) -> usize {
        let mut changes = self.changes.lock().unwrap_or_else(PoisonError::into_inner);
        let step = changes.len();
        changes.push(Vec::new());
        if let Some(recorder) = &self.recorder {
            recorder.begin(step);
        }
        step
    }

    /// The client was told that the step is done; `change` is what it did.
    pub fn confirm(&self, step: usize, change: Change) {
        self.changes.lock().unwrap_or_else(PoisonError::into_inner)[step] = change;
        if let Some(recorder) = &self.recorder {
            recorder.confirm(step);
        }
    }

    /// Whether what is done now is recorded and will be cut.
    pub fn is_recorded(&self) -> bool {
        self.recorder.is_some()
    }

    /// Makes each sync of the log take at least this long, so that commits gather behind it.
    pub fn slow_syncs(&self, delay: Duration) {
        if let Some(recorder) = &self.recorder {
            recorder.slow_syncs(delay);
        }
    }

    fn into_changes(self) -> Vec<Change> {
        self.changes
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

pub struct Workload {
    pub name: &'static str,
    pub setup: fn(&Path),
    pub run: fn(&Path, &Ledger, u64),
    pub recover: fn(&Path) -> Result<State, String>,
    pub go_on: fn(&Path, &Ledger, &State) -> Result<(), String>,
    /// Build the images at the path where the workload ran.
    pub in_place: bool,
    /// What the normal run checks of it.
    pub normal: Normal,
}

/// How much of a workload the normal run checks. A long run, and a test that expects a loss,
/// check all patterns at each cut.
#[derive(Debug, Clone, Copy)]
pub struct Normal {
    /// Images per cut: the one with nothing unsynced, and others in turn.
    pub images: usize,
    /// Cuts at random places, besides those around each barrier.
    pub random: usize,
    /// Images of which the recovery is cut too.
    pub second: usize,
}

/// The images that differ besides `Ordered` `Nothing`: under the other rule, `Nothing`, `All`,
/// `Metadata`, `Data` and `Torn` are the same ones.
fn others() -> impl Iterator<Item = (Rule, Pattern)> {
    RULES.into_iter().flat_map(|rule| {
        PATTERNS.into_iter().filter_map(move |pattern| {
            let by_rule = matches!(
                pattern,
                Pattern::Newest | Pattern::AllButOldest | Pattern::Random512 | Pattern::Random4096
            );
            let first = rule == Rule::Ordered && pattern != Pattern::Nothing;
            (by_rule || first).then_some((rule, pattern))
        })
    })
}

/// The images of cut number `cut`: all of them, or `some` of them.
fn combos(cut: usize, some: Option<usize>) -> Vec<(Rule, Pattern)> {
    let Some(some) = some else {
        return RULES
            .into_iter()
            .flat_map(|rule| PATTERNS.into_iter().map(move |pattern| (rule, pattern)))
            .collect();
    };
    let others: Vec<_> = others().collect();
    let turns = some.saturating_sub(1).min(others.len());
    let next = (0..turns).map(|i| others[(cut * turns + i) % others.len()]);
    std::iter::once((Rule::Ordered, Pattern::Nothing))
        .chain(next)
        .collect()
}

/// How much to check. [`Settings::from_env`] is what the normal tests use.
pub struct Settings {
    pub seed: u64,
    /// Cuts per workload. Each place around a sync, create, rename or unlink gets one, and
    /// random places make up the rest.
    pub cuts: usize,
    /// Only this cut (place and variant), rule and pattern.
    pub only: Option<(usize, u64, Option<Rule>, Option<Pattern>)>,
    /// Syncs that the disk only pretends to do.
    pub forget: Option<Arc<Forget>>,
    /// How many of the disks get their recovery cut as well.
    pub second_cuts: usize,
    /// Stop at the first failure.
    pub first_only: bool,
}

impl Settings {
    pub fn from_env() -> Self {
        let var = |name: &str| std::env::var(format!("RUSTSQL_POWER_LOSS_{name}")).ok();
        let number = |name: &str| var(name).and_then(|v| v.parse().ok());
        let cuts = number("CUTS").unwrap_or(0) as usize;
        let only = var("CUT").map(|cut| {
            let (place, variant) = cut.split_once(':').unwrap_or((&cut, "0"));
            let rule = var("RULE").and_then(|r| RULES.into_iter().find(|x| format!("{x:?}") == r));
            let pattern =
                var("PATTERN").and_then(|p| PATTERNS.into_iter().find(|x| format!("{x:?}") == p));
            (
                place.parse().expect("RUSTSQL_POWER_LOSS_CUT"),
                variant.parse().expect("RUSTSQL_POWER_LOSS_CUT"),
                rule,
                pattern,
            )
        });
        Settings {
            seed: number("SEED").unwrap_or(1),
            cuts,
            only,
            forget: None,
            second_cuts: (cuts / 20).max(6),
            first_only: false,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Counts {
    /// Places where the recording was cut.
    pub cuts: usize,
    /// Disks built from them, and how many of those were not the same.
    pub images: usize,
    pub distinct: usize,
    /// Images that lack something that was not durable, and that have a write in part.
    pub dropped: usize,
    pub torn: usize,
    pub second_cuts: usize,
    pub second_images: usize,
    pub syncs_forgotten: usize,
    /// The server refused to start on a torn group commit of which nothing was acknowledged,
    /// as `RECOVERY.md` section 2 says it does.
    pub refused_torn_batch: usize,
}

pub struct Report {
    pub counts: Counts,
    pub failures: usize,
    /// The first few, described.
    pub messages: Vec<String>,
}

static SCRATCH: AtomicU64 = AtomicU64::new(0);

/// A directory for one workload, in memory where the system has room for it: syncs on a real
/// disk cost time and prove nothing here.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let shm = Path::new("/dev/shm");
        let base = if shm.is_dir() && fs::create_dir_all(shm.join("rustsql_power_loss")).is_ok() {
            shm.join("rustsql_power_loss")
        } else {
            std::env::temp_dir().join("rustsql_power_loss")
        };
        let dir = base.join(format!(
            "{name}_{}_{}",
            std::process::id(),
            SCRATCH.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create the scratch directory");
        Scratch(fs::canonicalize(dir).expect("canonical scratch directory"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs `work` and turns a panic into an error.
fn guarded<T>(work: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or_else(|panic| {
        let text = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("?");
        Err(format!("panicked: {text}"))
    })
}

/// The start of the name of a fact that may be there early, see [`Expected::check`].
pub const AT_LEAST: &str = "at least: ";

/// What the ledger allows after a cut.
struct Expected<'a> {
    state: State,
    in_flight: Vec<&'a Change>,
}

impl<'a> Expected<'a> {
    /// From `base`, for a cut after the events before `position` from `from` on.
    fn at(
        base: &State,
        events: &[Event],
        from: usize,
        position: usize,
        changes: &'a [Change],
    ) -> Self {
        let mut state = base.clone();
        let mut begun = BTreeSet::new();
        for event in &events[from..position.max(from)] {
            match event {
                Event::Begin(step) => {
                    begun.insert(*step);
                }
                Event::Confirm(step) => {
                    begun.remove(step);
                    apply(&mut state, &changes[*step]);
                }
                _ => {}
            }
        }
        Expected {
            state,
            in_flight: begun.iter().map(|&step| &changes[step]).collect(),
        }
    }

    /// Every confirmed step is there, and each step in flight wholly or not at all. A fact
    /// whose name begins with [`AT_LEAST`] may also be there before anything said so: what is
    /// kept can be ahead of what was confirmed.
    fn check(&self, found: &State) -> Result<(), String> {
        let mut state = self.state.clone();
        for change in &self.in_flight {
            let done = change
                .iter()
                .all(|(key, value)| found.get(key) == value.as_ref());
            if done {
                apply(&mut state, change);
            }
        }
        for (key, value) in found {
            if key.starts_with(AT_LEAST) && !state.contains_key(key) {
                state.insert(key.clone(), value.clone());
            }
        }
        if state == *found {
            return Ok(());
        }
        let wrong: Vec<String> = difference(&state, found)
            .into_iter()
            .map(|(key, value)| match (state.get(&key), value) {
                (Some(_), None) => format!("lost {key}"),
                (None, Some(value)) => format!("made up {key} = {value}"),
                (want, value) => format!("{key} is {value:?}, not {want:?}"),
            })
            .collect();
        Err(format!(
            "{} facts are wrong ({} steps in flight): {}",
            wrong.len(),
            self.in_flight.len(),
            wrong[..wrong.len().min(6)].join("; ")
        ))
    }
}

struct Run<'a> {
    workload: &'a Workload,
    settings: &'a Settings,
    scratch: Scratch,
    /// Where the images are built.
    image_dir: PathBuf,
    /// What each distinct image recovered to.
    outcomes: HashMap<u64, Result<State, String>>,
    counts: Counts,
    failures: usize,
    messages: Vec<String>,
}

impl Run<'_> {
    /// Recovers `image`, or says what an equal one recovered to.
    fn outcome(&mut self, image: &Image) -> Result<State, String> {
        let digest = image.digest();
        if let Some(outcome) = self.outcomes.get(&digest) {
            return outcome.clone();
        }
        let dir = &self.image_dir;
        image.write_to(dir).expect("write the image");
        let (recover, go_on) = (self.workload.recover, self.workload.go_on);
        let outcome = guarded(|| {
            let state = recover(dir)?;
            // The recovered directory goes on working.
            go_on(dir, &Ledger::new(None), &state)
                .map_err(|err| format!("after recovery: {err}"))?;
            Ok(state)
        });
        self.outcomes.insert(digest, outcome.clone());
        outcome
    }

    fn fail(&mut self, what: String, image: &Image) {
        self.failures += 1;
        if self.messages.len() >= 5 {
            return;
        }
        let kept = std::env::temp_dir().join(format!(
            "rustsql_power_loss_failures/{}_{}_{}",
            self.workload.name,
            std::process::id(),
            self.failures
        ));
        // Tests that expect failures keep nothing.
        let kept = match self.settings.forget {
            None => {
                image.write_to(&kept).expect("keep the failing image");
                format!("\n  the disk is kept in {}", kept.display())
            }
            Some(_) => String::new(),
        };
        self.messages.push(format!("{what}{kept}"));
    }
}

/// The places to cut, each with the variant of its random choices.
fn cuts(
    recorded: &Recorded,
    settings: &Settings,
    random: usize,
    rng: &mut Rng,
) -> Vec<(usize, u64)> {
    if let Some((place, variant, ..)) = settings.only {
        return vec![(place.min(recorded.events.len()), variant)];
    }
    let events = &recorded.events;
    // Before each of these operations and after it has ended.
    let mut ends = HashMap::new();
    for (index, event) in events.iter().enumerate() {
        if let Event::End { seq, .. } = event {
            ends.insert(*seq, index);
        }
    }
    let mut places = BTreeSet::from([events.len()]);
    for (index, event) in events.iter().enumerate() {
        if let Event::Start { seq, .. } = event
            && event.is_barrier()
        {
            places.insert(index);
            if let Some(end) = ends.get(seq) {
                places.insert(end + 1);
            }
        }
    }
    let mut cuts: Vec<(usize, u64)> = places.into_iter().map(|place| (place, 0)).collect();
    let mut taken: HashMap<usize, u64> = cuts.iter().map(|&(place, _)| (place, 1)).collect();
    // A place can come twice: the random patterns are different each time.
    for _ in 0..settings.cuts.saturating_sub(cuts.len()).max(random) {
        let place = rng.below(events.len() + 1);
        let variant = taken.entry(place).or_default();
        cuts.push((place, *variant));
        *variant += 1;
    }
    cuts.sort_unstable();
    cuts
}

fn record(root: &Path, work: impl FnOnce(&Ledger)) -> (Recorded, Vec<Change>) {
    let (recorder, observing) = Recorder::start(root);
    let ledger = Ledger::new(Some(recorder.clone()));
    work(&ledger);
    let recorded = recorder.finish();
    drop(observing);
    (recorded, ledger.into_changes())
}

/// Runs the workload and checks it, and reports what failed.
pub fn check(workload: &Workload, settings: &Settings) -> Report {
    let started = Instant::now();
    let scratch = Scratch::new(workload.name);
    let root = scratch.0.join("live");
    fs::create_dir(&root).expect("create the root");
    (workload.setup)(&root);
    let (recorded, changes) = record(&root, |ledger| (workload.run)(&root, ledger, settings.seed));

    let image_dir = match workload.in_place {
        true => root,
        false => scratch.0.join("image"),
    };
    let mut run = Run {
        workload,
        settings,
        scratch,
        image_dir,
        outcomes: HashMap::new(),
        counts: Counts::default(),
        failures: 0,
        messages: Vec::new(),
    };
    // What was there when the recording started.
    let initial = Replay::new(&recorded).image(Pattern::Nothing, Rule::Ordered, 0);
    let initial = run
        .outcome(&initial)
        .unwrap_or_else(|err| panic!("{}: the set-up does not recover: {err}", workload.name));

    let mut rng = Rng(settings.seed);
    let mut replay = Replay::new(&recorded);
    if let Some(forget) = &settings.forget {
        replay.forget_syncs(forget.clone());
    }
    let normal = (settings.cuts == 0 && settings.forget.is_none() && settings.only.is_none())
        .then_some(workload.normal);
    // Images to cut the recovery of, with the place where each was made.
    let mut again: Vec<(Image, usize)> = Vec::new();
    let mut seen = HashSet::new();
    let cuts = cuts(
        &recorded,
        settings,
        normal.map_or(40, |n| n.random),
        &mut rng,
    );
    'cuts: for (number, &(place, variant)) in cuts.iter().enumerate() {
        replay.advance_to(place);
        run.counts.cuts += 1;
        let expected = Expected::at(&initial, &recorded.events, 0, place, &changes);
        {
            for (rule, pattern) in combos(number, normal.map(|n| n.images)) {
                if let Some((.., only_rule, only_pattern)) = settings.only
                    && (only_rule.is_some_and(|r| r != rule)
                        || only_pattern.is_some_and(|p| p != pattern))
                {
                    continue;
                }
                let image = replay.image(pattern, rule, settings.seed.wrapping_add(variant));
                run.counts.images += 1;
                run.counts.dropped += usize::from(image.dropped);
                run.counts.torn += usize::from(image.torn);
                if seen.insert(image.digest()) {
                    run.counts.distinct += 1;
                    if image.dropped {
                        again.push((image.clone(), place));
                    }
                }
                let outcome = run.outcome(&image);
                let Err(err) = outcome.and_then(|found| expected.check(&found)) else {
                    continue;
                };
                if only_refused_a_torn_batch(&mut run, &replay, &image, &expected, &err) {
                    run.counts.refused_torn_batch += 1;
                    continue;
                }
                let name = workload.name;
                let seed = settings.seed;
                let before = recorded.describe(place, 8);
                run.fail(
                    format!(
                        "workload {name} seed {seed} cut {place}:{variant} {rule:?} {pattern:?}: {err}\n  the last operations before the cut:\n{before}\n  again: RUSTSQL_POWER_LOSS_SEED={seed} RUSTSQL_POWER_LOSS_CUT={place}:{variant} RUSTSQL_POWER_LOSS_RULE={rule:?} RUSTSQL_POWER_LOSS_PATTERN={pattern:?} cargo test --test power_loss {name}"
                    ),
                    &image,
                );
                if settings.first_only {
                    break 'cuts;
                }
            }
        }
    }
    run.counts.syncs_forgotten = replay.forgotten;

    if !(settings.first_only && run.failures > 0) {
        // All of them when one cut is looked at.
        let wanted = match settings.only {
            None => (normal.map_or(settings.second_cuts, |n| n.second)).min(again.len()),
            Some(_) => again.len(),
        };
        for k in 0..wanted {
            // Spread over the recording.
            let (image, place) = &again[k * again.len() / wanted];
            let expected = Expected::at(&initial, &recorded.events, 0, *place, &changes);
            let some = normal.map(|n| n.images);
            cut_recovery(&mut run, image, &expected, *place, some, &mut rng);
        }
    }

    if settings.cuts > 0 || std::env::var_os("RUSTSQL_POWER_LOSS_COUNTS").is_some() {
        let line = format!(
            "{}: {:?}, {} failures, {:.1} s\n",
            workload.name,
            run.counts,
            run.failures,
            started.elapsed().as_secs_f64()
        );
        // Not `eprintln!`, which a test keeps to itself.
        let _ = std::io::stderr().write_all(line.as_bytes());
    }
    drop(run.scratch);
    Report {
        counts: run.counts,
        failures: run.failures,
        messages: run.messages,
    }
}

/// Records the recovery of `image` and one write after it, cuts that and recovers again.
fn cut_recovery(
    run: &mut Run<'_>,
    image: &Image,
    first: &Expected<'_>,
    first_place: usize,
    some: Option<usize>,
    rng: &mut Rng,
) {
    let dir = run.image_dir.clone();
    image.write_to(&dir).expect("write the image");
    let workload = run.workload;
    let mut shown = None;
    let mut opened_at = 0;
    let (recorded, changes) = record(&dir, |ledger| {
        let opening = ledger.begin();
        shown = guarded(|| (workload.recover)(&dir)).ok();
        ledger.confirm(opening, Change::new());
        opened_at = opening;
        if let Some(shown) = &shown {
            // Its failure shows when the image itself is checked.
            let _ = guarded(|| (workload.go_on)(&dir, ledger, shown));
        }
    });
    let Some(shown) = shown else { return };
    let opened = recorded
        .events
        .iter()
        .position(|event| matches!(event, Event::Confirm(step) if *step == opened_at))
        .expect("recovery was confirmed");

    let mut replay = Replay::new(&recorded);
    if let Some(forget) = &run.settings.forget {
        replay.forget_syncs(forget.clone());
    }
    let settings = Settings {
        seed: run.settings.seed,
        cuts: 0,
        only: None,
        forget: None,
        second_cuts: 0,
        first_only: false,
    };
    let random = if some.is_some() { 1 } else { 4 };
    let mut places = cuts(&recorded, &settings, random, rng);
    places.dedup_by_key(|cut| cut.0);
    for (number, (place, _)) in places.into_iter().enumerate() {
        replay.advance_to(place);
        run.counts.second_cuts += 1;
        // Once a client has seen the recovered database, that is what it holds.
        let later;
        let expected = if place <= opened {
            first
        } else {
            later = Expected::at(&shown, &recorded.events, opened + 1, place, &changes);
            &later
        };
        {
            for (rule, pattern) in combos(number + first_place, some) {
                let image = replay.image(pattern, rule, run.settings.seed);
                run.counts.second_images += 1;
                let outcome = run.outcome(&image);
                let Err(err) = outcome.and_then(|found| expected.check(&found)) else {
                    continue;
                };
                if only_refused_a_torn_batch(run, &replay, &image, expected, &err) {
                    run.counts.refused_torn_batch += 1;
                    continue;
                }
                let name = run.workload.name;
                run.fail(
                    format!(
                        "workload {name} seed {seed} second cut {place} {rule:?} {pattern:?} of the recovery after cut {first_place}: {err}\n  again: RUSTSQL_POWER_LOSS_SEED={seed} RUSTSQL_POWER_LOSS_CUT={first_place} cargo test --test power_loss {name}",
                        seed = run.settings.seed
                    ),
                    &image,
                );
            }
        }
    }
}

/// Whether the failure is the refusal to start that `RECOVERY.md` section 2 describes: several
/// commits written with one sync, torn so that a later one is intact. It is no loss only if
/// nothing that was acknowledged is in the torn part: with the unsynced writes of the log taken
/// away, the same disk must recover to what the ledger allows.
fn only_refused_a_torn_batch(
    run: &mut Run<'_>,
    replay: &Replay<'_>,
    image: &Image,
    expected: &Expected<'_>,
    err: &str,
) -> bool {
    // How recovery words it depends on what the first torn frame looks like.
    let refusal = ["interior WAL corruption", "corrupt checksum"];
    if !refusal.iter().any(|words| err.contains(words)) || run.settings.forget.is_some() {
        return false;
    }
    let durable = replay.image(Pattern::Nothing, Rule::Ordered, 0);
    let written = replay.image(Pattern::All, Rule::Ordered, 0);
    let wal = format!("{DATA_DIR}/rustsql.wal");
    let commits = |image: &Image| image.file(&wal).map_or(0, commit_frames);
    if commits(&written) < commits(&durable) + 2 {
        return false;
    }
    let mut without = image.clone();
    let mut replaced = false;
    for (path, content) in &mut without.entries {
        if path.ends_with("rustsql.wal")
            && let Some(synced) = durable.entries.get(path)
            && synced != content
        {
            content.clone_from(synced);
            replaced = true;
        }
    }
    replaced
        && run
            .outcome(&without)
            .and_then(|found| expected.check(&found))
            .is_ok()
}

/// How many commit records the log holds, up to where it was not written.
fn commit_frames(wal: &[u8]) -> usize {
    let (mut at, mut commits) = (32, 0);
    while let Some(header) = wal.get(at..at + 32)
        && header.starts_with(b"FLAW")
    {
        commits += usize::from(header[20] == 2 || header[20] == 6);
        at += 36 + u32::from_le_bytes(header[28..32].try_into().expect("four bytes")) as usize;
    }
    commits
}

/// Checks a workload as the normal tests do: no failure, and something of each kind was tried.
pub fn assert_no_loss(workload: &Workload) {
    let settings = Settings::from_env();
    let report = check(workload, &settings);
    assert!(
        report.failures == 0,
        "{} failures, the first ones:\n{}",
        report.failures,
        report.messages.join("\n")
    );
    let counts = &report.counts;
    if settings.only.is_none() {
        // A simulation that drops nothing tests nothing.
        assert!(
            counts.cuts > 0
                && counts.distinct > 1
                && counts.dropped > 0
                && counts.torn > 0
                && counts.second_cuts > 0
                && counts.second_images > 0,
            "{}: {counts:?}",
            workload.name
        );
    }
}
