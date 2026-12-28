//! A channel that keeps only the last value of each key.
//!
//! For news about a peer that the packet path must hand on without waiting, and that the peer can
//! repeat as often as it likes. A reader that is slow gets the state of each peer once, so what
//! waits has the size of the netmap at most.

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use tokio::sync::Notify;

/// Make a channel.
pub(crate) fn channel<K, V>() -> (Sender<K, V>, Receiver<K, V>) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            values: HashMap::new(),
            order: VecDeque::new(),
            sender_gone: false,
        }),
        changed: Notify::new(),
    });
    (Sender(shared.clone()), Receiver(shared))
}

struct Shared<K, V> {
    state: Mutex<State<K, V>>,
    /// Wakes the one reader. A permit is kept when it does not wait, so it misses nothing.
    changed: Notify,
}

struct State<K, V> {
    values: HashMap<K, V>,
    /// The keys of `values`, the one that waits longest first.
    order: VecDeque<K>,
    sender_gone: bool,
}

impl<K, V> Shared<K, V> {
    fn lock(&self) -> MutexGuard<'_, State<K, V>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The sending end.
pub(crate) struct Sender<K, V>(Arc<Shared<K, V>>);

impl<K: Copy + Eq + Hash, V> Sender<K, V> {
    /// Replace the value of `key`. It keeps its place if the one before was not read yet.
    pub(crate) fn send(&self, key: K, value: V) {
        self.send_with(key, value, |pending, new| *pending = new);
    }

    /// Combine a new value with the one still waiting for this key, if any.
    pub(crate) fn send_with(&self, key: K, value: V, merge: impl FnOnce(&mut V, V)) {
        use std::collections::hash_map::Entry;

        let mut state = self.0.lock();
        match state.values.entry(key) {
            Entry::Occupied(mut entry) => merge(entry.get_mut(), value),
            Entry::Vacant(entry) => {
                entry.insert(value);
                state.order.push_back(key);
            }
        }
        drop(state);
        self.0.changed.notify_one();
    }
}

impl<K, V> Drop for Sender<K, V> {
    fn drop(&mut self) {
        self.0.lock().sender_gone = true;
        self.0.changed.notify_one();
    }
}

/// The receiving end.
pub(crate) struct Receiver<K, V>(Arc<Shared<K, V>>);

impl<K: Copy + Eq + Hash, V> Receiver<K, V> {
    /// The value that waits longest, or `None` when the sender is gone and none is left. Cancel-safe.
    pub(crate) async fn recv(&mut self) -> Option<V> {
        loop {
            {
                let mut state = self.0.lock();
                if let Some(key) = state.order.pop_front() {
                    return state.values.remove(&key);
                }
                if state.sender_gone {
                    return None;
                }
            }
            self.0.changed.notified().await;
        }
    }

    /// The value that waits longest, if there is one now.
    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Option<V> {
        let mut state = self.0.lock();
        let key = state.order.pop_front()?;
        state.values.remove(&key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// However often each key is sent, a reader that comes late gets one value for each: the last.
    #[tokio::test]
    async fn a_slow_reader_gets_the_last_value_of_each_key() {
        let (tx, mut rx) = channel();
        for n in 0..10_000 {
            tx.send(n % 3, n);
        }
        assert_eq!(tx.0.lock().values.len(), 3);
        assert_eq!(tx.0.lock().order.len(), 3);
        for expected in [9999, 9997, 9998] {
            assert_eq!(rx.recv().await, Some(expected));
        }
        tx.send(1, 5);
        drop(tx);
        assert_eq!(rx.recv().await, Some(5));
        assert_eq!(rx.recv().await, None);
    }

    /// A reader that waits wakes up for a value and for the end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_wakeup_is_lost() {
        let (tx, mut rx) = channel();
        let reader = tokio::spawn(async move {
            let mut last = None;
            while let Some(n) = rx.recv().await {
                assert!(last < Some(n));
                last = Some(n);
            }
            last
        });
        for n in 0..20_000 {
            tx.send((), n);
            if n % 64 == 0 {
                tokio::task::yield_now().await;
            }
        }
        drop(tx);
        assert_eq!(reader.await.unwrap(), Some(19_999));
    }
}
