//! `Endpoint::set_private_key` allocates nothing beyond the retired-initiation `Vec`
//! (`docs/S4A2-SCOPE.md`, review invariant), also on a thread that has not drawn a random number
//! yet: the recovery jitter is drawn in `PreparedKeyChange::new` (review 96 R2-B2).
//!
//! A test binary of its own, so the counting allocator sees no other test.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, NodeKeyPair, PeerConfig, PeerId, PreparedKeyChange};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct CountingAllocator;
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn count() {
    if COUNTING.get() {
        ALLOCATIONS.set(ALLOCATIONS.get() + 1);
    }
}

// SAFETY: forward allocation operations unchanged to System. Counting touches only two
// const-initialised thread-locals and no pointer or layout supplied by the caller.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: caller provided a valid allocation layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: caller provided a matching live allocation and layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count();
        // SAFETY: caller provided valid reallocation arguments.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

/// A key restored after a withdrawal, with a packet staged while there was no key: no initiation
/// is retired, but the change schedules the recovery. Committed on a fresh thread, it allocates
/// nothing.
#[test]
fn restoring_a_key_on_a_fresh_thread_allocates_nothing() {
    let peer = PeerId(1);
    let mut ep = Endpoint::new(NodeKeyPair::new());
    ep.upsert_peer(
        peer,
        PeerConfig {
            key: NodeKeyPair::new().public,
            psk: [7; 32].into(),
            persistent_keepalive_interval: None,
            hybrid: false,
        },
    );
    let withdraw = PreparedKeyChange::new(None, ep.peer_set_version());
    drop(ep.set_private_key(withdraw).expect("current"));
    let sent = ep.send([(peer, vec![PacketMut::from(&b"staged"[..])])]);
    assert!(
        sent.to_peers.values().all(Vec::is_empty),
        "staged, not sent"
    );
    assert!(ep.next_event().is_none());

    let change = PreparedKeyChange::new(Some(NodeKeyPair::new()), ep.peer_set_version());
    let (ep, allocations) = std::thread::spawn(move || {
        let mut ep = ep;
        COUNTING.set(true);
        let changed = ep.set_private_key(change);
        COUNTING.set(false);
        let changed = changed.expect("current");
        assert_eq!(changed.retired_initiations(), 0);
        drop(changed);
        (ep, ALLOCATIONS.get())
    })
    .join()
    .expect("the committing thread");
    assert_eq!(allocations, 0, "set_private_key allocated");
    assert!(ep.next_event().is_some(), "the recovery is scheduled");
}
