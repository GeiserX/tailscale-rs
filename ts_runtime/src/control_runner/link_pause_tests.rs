//! The runner's wiring of the host link: a `LinkState` on the bus pauses and resumes its control
//! client. The client's own behaviour is tested in `ts_control`.

use std::time::Duration;

use kameo::actor::Spawn as _;

use super::*;
use crate::key_handoff::tests::Stack;

/// A runner past registration, over `stack`'s bus, and the handle of its control client.
async fn runner(stack: &Stack) -> (ActorRef<ControlRunner>, ts_control::ControlHandle) {
    let (state_tx, _state_rx) = watch::channel(crate::DeviceState::Connecting);
    let config = ts_control::Config::default();
    let registered = AsyncControlClient::unstarted_for_test(
        &config,
        &stack.env.keys,
        Epoch::initial(),
        LoginGen::next(),
    );
    let handle = registered.0.handle().clone();
    let runner = ControlRunner::spawn_with_mailbox(
        Params {
            config,
            auth_key: None,
            login: Default::default(),
            env: stack.env.clone(),
            state_tx,
            key_tx: stack.key_tx.clone(),
            key_held: watch::Sender::new(None),
            tka_authority: watch::Sender::new(None),
            home_region: watch::Sender::new(None),
            control_time: watch::Sender::new(None),
            client_version: watch::Sender::new(None),
            epoch: watch::Sender::new(Epoch::initial()),
            tka_store: TkaChainStore::memory(),
            health: crate::health::HealthTracker::new(),
            direct: stack.direct.clone(),
            multiderp: stack.multiderp.clone(),
            dataplane: stack.dataplane.clone(),
            registered: Some((registered.0, registered.1, registered.2, None)),
        },
        kameo::mailbox::unbounded(),
    );
    runner.wait_for_startup().await;
    assert!(runner.is_alive(), "the runner starts");
    (runner, handle)
}

async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A link-down message on the bus pauses the runner's client and a link-up resumes it, through the
/// subscription the runner makes in the start-up code both of its paths share.
#[tokio::test]
async fn link_state_on_the_bus_pauses_the_runners_client() {
    let stack = Stack::start().await;
    let (_runner, handle) = runner(&stack).await;
    assert!(!handle.link_paused());
    stack.env.publish(LinkState { up: false }).await.unwrap();
    until("the pause", || handle.link_paused()).await;
    stack.env.publish(LinkState { up: true }).await.unwrap();
    until("the resume", || !handle.link_paused()).await;
}
