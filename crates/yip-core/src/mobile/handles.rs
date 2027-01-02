#![forbid(unsafe_code)]

//! Numbered handles for objects the phone apps hold.
//!
//! The apps get a number, never an address. A number that was released, or
//! never given out, finds nothing, and a call still running when its object is
//! released keeps that object until it returns.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

struct Live<T> {
    last: usize,
    objects: BTreeMap<usize, Arc<T>>,
}

pub(crate) struct HandleRegistry<T>(Mutex<Live<T>>);

impl<T> HandleRegistry<T> {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(Live {
            last: 0,
            objects: BTreeMap::new(),
        }))
    }

    fn live(&self) -> MutexGuard<'_, Live<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps `object` and returns its handle: never 0, and never used again.
    pub(crate) fn insert(&self, object: T) -> usize {
        let mut live = self.live();
        live.last += 1;
        let handle = live.last;
        live.objects.insert(handle, Arc::new(object));
        handle
    }

    pub(crate) fn get(&self, handle: usize) -> Option<Arc<T>> {
        self.live().objects.get(&handle).cloned()
    }

    pub(crate) fn remove(&self, handle: usize) -> Option<Arc<T>> {
        self.live().objects.remove(&handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_released_handle_finds_nothing_and_is_not_reused() {
        let reg = HandleRegistry::new();
        let first = reg.insert("a");
        assert_ne!(first, 0);
        let held = reg.get(first).expect("live");
        assert_eq!(reg.remove(first).as_deref(), Some(&"a"));
        assert!(reg.get(first).is_none());
        assert!(reg.remove(first).is_none());
        assert_eq!(*held, "a", "a call under way keeps its object");
        let second = reg.insert("b");
        assert_ne!(second, first);
        assert!(reg.get(first).is_none());
        assert!(reg.get(0).is_none());
        assert_eq!(reg.get(second).as_deref(), Some(&"b"));
    }
}
