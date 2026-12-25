//! The lock of the catalog, and the work that its holders do for each other.
//!
//! Each hand-over of a mutex to a sleeping thread costs the time to wake it, during which nobody
//! uses the mutex. Commits are short and come from many threads, so they queue what they have to do
//! instead, and the thread that has the lock does it before it lets go. For everyone else this is
//! the same as if the owner of the work had been the next one to take the lock.

use std::collections::VecDeque;
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread::{self, Thread};
use std::time::Duration;

use super::{Catalog, SharedCatalog};

/// How often a holder looks for new work before it leaves the rest to the owners.
const MAX_ROUNDS: usize = 8;

type Work = Box<dyn FnOnce(&SharedCatalog, &mut Catalog) + Send>;

struct Job {
    run: Work,
    owner: Thread,
}

/// Work that waits for the catalog lock.
#[derive(Default)]
pub(super) struct Jobs {
    /// The length of `queue`.
    waiting: AtomicUsize,
    /// A leaf lock.
    queue: Mutex<VecDeque<Job>>,
    /// The length of `later`.
    waiting_later: AtomicUsize,
    /// What the work left for the time when the catalog is not locked. A leaf lock.
    later: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

impl fmt::Debug for Jobs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jobs")
            .field("waiting", &self.waiting)
            .finish_non_exhaustive()
    }
}

impl Jobs {
    fn queue(&self) -> MutexGuard<'_, VecDeque<Job>> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, job: Job, first: bool) {
        let mut queue = self.queue();
        match first {
            true => queue.push_front(job),
            false => queue.push_back(job),
        }
        self.waiting.store(queue.len(), Ordering::Release);
    }

    fn run_later(&self) {
        if self.waiting_later.load(Ordering::Acquire) == 0 {
            return;
        }
        let works = {
            let mut later = self.later.lock().unwrap_or_else(PoisonError::into_inner);
            self.waiting_later.store(0, Ordering::Release);
            std::mem::take(&mut *later)
        };
        for work in works {
            work();
        }
    }

    fn take(&self) -> VecDeque<Job> {
        let mut queue = self.queue();
        self.waiting.store(0, Ordering::Release);
        std::mem::take(&mut *queue)
    }
}

/// The locked catalog.
///
/// Never let go of it while holding a lock that comes after it in the lock order: the work of
/// other threads may take that lock.
#[derive(Debug)]
pub struct CatalogLock<'a> {
    shared: &'a SharedCatalog,
    /// `None` only while this is dropped.
    catalog: Option<MutexGuard<'a, Catalog>>,
}

impl Deref for CatalogLock<'_> {
    type Target = Catalog;

    fn deref(&self) -> &Catalog {
        self.catalog.as_ref().expect("the catalog is locked")
    }
}

impl DerefMut for CatalogLock<'_> {
    fn deref_mut(&mut self) -> &mut Catalog {
        self.catalog.as_mut().expect("the catalog is locked")
    }
}

impl Drop for CatalogLock<'_> {
    fn drop(&mut self) {
        let jobs = &self.shared.jobs;
        for _ in 0..MAX_ROUNDS {
            let Some(mut catalog) = self.catalog.take() else {
                return;
            };
            let mut owners = Vec::new();
            if !thread::panicking() && jobs.waiting.load(Ordering::Acquire) > 0 {
                let _others = crate::memory::work_of_others();
                for job in jobs.take() {
                    (job.run)(self.shared, &mut catalog);
                    owners.push(job.owner);
                }
            }
            drop(catalog);
            jobs.run_later();
            for owner in owners {
                owner.unpark();
            }
            // Pairs with the one in `run`: either this thread sees the new job, or its owner sees
            // that the lock is free.
            fence(Ordering::SeqCst);
            if jobs.waiting.load(Ordering::Relaxed) == 0 {
                return;
            }
            if thread::panicking() {
                break;
            }
            // Whoever has the lock now does the work.
            self.catalog = self.shared.try_lock_catalog();
        }
        drop(self.catalog.take());
        for job in jobs.queue().iter() {
            job.owner.unpark();
        }
    }
}

impl SharedCatalog {
    pub fn lock(&self) -> CatalogLock<'_> {
        CatalogLock {
            shared: self,
            catalog: Some(self.inner.lock().unwrap_or_else(PoisonError::into_inner)),
        }
    }

    fn try_lock_catalog(&self) -> Option<MutexGuard<'_, Catalog>> {
        match self.inner.try_lock() {
            Ok(catalog) => Some(catalog),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// Runs `work` soon after the lock of the catalog, which the caller has, is let go.
    pub(super) fn after_unlock(&self, work: impl FnOnce() + Send + 'static) {
        let mut later = (self.jobs.later.lock()).unwrap_or_else(PoisonError::into_inner);
        later.push(Box::new(work));
        self.jobs
            .waiting_later
            .store(later.len(), Ordering::Release);
    }

    /// Runs `work` with the catalog locked, maybe on another thread that has the lock already.
    /// The caller must not hold the catalog lock, nor any lock that `work` takes.
    ///
    /// `first` puts it before the work of the others. Work that takes long should lock the catalog
    /// itself, so that no other statement has to do it.
    pub(crate) fn run_locked<R: Send + 'static>(
        &self,
        first: bool,
        work: impl FnOnce(&SharedCatalog, &mut Catalog) -> R + Send + 'static,
    ) -> R {
        /// Only a safeguard: the owner is woken when its work is done or left to it.
        const LOOK_AGAIN: Duration = Duration::from_millis(5);

        if let Some(catalog) = self.try_lock_catalog() {
            let mut catalog = CatalogLock {
                shared: self,
                catalog: Some(catalog),
            };
            return work(self, &mut catalog);
        }
        let outcome = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&outcome);
        let run = move |shared: &SharedCatalog, catalog: &mut Catalog| {
            let done = catch_unwind(AssertUnwindSafe(|| work(shared, catalog)));
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(done);
        };
        self.jobs.add(
            Job {
                run: Box::new(run),
                owner: thread::current(),
            },
            first,
        );
        fence(Ordering::SeqCst);
        loop {
            let done = outcome
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            match done {
                Some(Ok(result)) => return result,
                Some(Err(panic)) => resume_unwind(panic),
                None => {}
            }
            match self.try_lock_catalog() {
                // Letting go of it does the work.
                Some(catalog) => drop(CatalogLock {
                    shared: self,
                    catalog: Some(catalog),
                }),
                None => thread::park_timeout(LOOK_AGAIN),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All work is done once and one at a time, next to threads that take the lock themselves, and
    /// a panic reaches the thread whose work it was.
    #[test]
    fn work_of_many_threads_is_done_once() {
        let shared = SharedCatalog::new();
        let count = Arc::new(Mutex::new((0u32, false)));
        thread::scope(|scope| {
            for id in 0..8 {
                let (shared, count) = (&shared, &count);
                scope.spawn(move || {
                    for i in 0..2000 {
                        if i % 5 == id % 5 {
                            let catalog = shared.lock();
                            let mut now = count.try_lock().expect("the lock is held");
                            now.0 += 1;
                            drop(now);
                            drop(catalog);
                            continue;
                        }
                        let of_all = Arc::clone(count);
                        let work = move |_: &SharedCatalog, _: &mut Catalog| {
                            let mut now = of_all.try_lock().expect("the lock is held");
                            now.0 += 1;
                            i
                        };
                        assert_eq!(shared.run_locked(i % 3 == 0, work), i);
                    }
                });
            }
        });
        assert_eq!(count.lock().unwrap().0, 16_000);

        let held = shared.lock();
        thread::scope(|scope| {
            let failed = scope.spawn(|| {
                catch_unwind(AssertUnwindSafe(|| {
                    shared.run_locked(false, |_, _| panic!("of this work"))
                }))
                .is_err()
            });
            while shared.jobs.waiting.load(Ordering::Acquire) == 0 {
                thread::yield_now();
            }
            drop(held);
            assert!(failed.join().unwrap());
        });
        assert_eq!(shared.run_locked(false, |_, _| 7), 7);
    }
}
