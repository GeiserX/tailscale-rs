//! Common lifecycle for OS notification sources and the polling fallback.

use std::time::{Duration, SystemTime};

use super::{
    DEBOUNCE_MAX_WAIT, DEBOUNCE_SETTLE, LinkChangeEvent, LinkMonitorHandle, NetworkState,
    debounce_events, io, mpsc, watch,
};

// Go v1.106.0 net/netmon/polling.go:59-80 (normal desktop interval).
const POLL: Duration = Duration::from_secs(10);

/// Subscribe before taking the baseline (Go v1.106.0 net/netmon/netmon.go:377-406).
/// The subscription future forwards hints, never actions. If it cannot open or stops,
/// use the same state reader on a timer. The initial snapshot is silent, including after
/// a transient startup read error. Dropping the handle cancels the entire pipeline.
///
/// # Panics
///
/// Panics when called outside a Tokio runtime, because it spawns the watcher task. The
/// runtime must also have its time driver enabled, or the watcher's timers panic.
pub fn watch_changes<R, S>(
    mut shutdown: watch::Receiver<bool>,
    subscribe: impl FnOnce(mpsc::Sender<()>) -> io::Result<R>,
    snapshot: impl Fn() -> S + Send + Sync + 'static,
) -> (mpsc::Receiver<LinkChangeEvent>, LinkMonitorHandle)
where
    R: Future<Output = io::Result<()>> + Send + 'static,
    S: Future<Output = io::Result<NetworkState>> + Send,
{
    let (raw_tx, raw_rx) = mpsc::channel(super::CHANNEL_BOUND);
    let (settled_tx, mut settled_rx) = mpsc::channel(1);
    let (events_tx, events_rx) = mpsc::channel(1);
    let reader = subscribe(raw_tx.clone());
    let task = tokio::spawn(async move {
        let hints = async move {
            let result = match reader {
                Ok(read) => read.await,
                Err(err) => Err(err),
            };
            if let Err(err) = result {
                tracing::warn!(%err, "link notifications unavailable, polling interface state");
            }
            loop {
                tokio::time::sleep(POLL).await;
                if raw_tx.send(()).await.is_err() {
                    return;
                }
            }
        };
        let classify = async {
            let mut last = None;
            let mut wall = SystemTime::now();
            loop {
                let now = SystemTime::now();
                let elapsed = now.duration_since(wall).unwrap_or_default();
                match snapshot().await {
                    Ok(state) => {
                        wall = now;
                        if let Some(old) = &last
                            && let Some(event) = state.change(old, elapsed)
                            && events_tx.send(event.into()).await.is_err()
                        {
                            return;
                        }
                        last = Some(state);
                    }
                    Err(err) => {
                        // Keep the last good state. Retry even without another kernel hint.
                        tracing::warn!(%err, "reading interface state");
                        tokio::select! {
                            _ = tokio::time::sleep(POLL) => {}
                            _ = settled_rx.recv() => {}
                        }
                        continue;
                    }
                }
                // Go net/netmon/netmon.go:717-749 also checks wall time while idle.
                loop {
                    tokio::select! {
                        _ = settled_rx.recv() => break,
                        _ = tokio::time::sleep(Duration::from_secs(15)) => {
                            if wall.elapsed().unwrap_or_default() > Duration::from_millis(22_500) {
                                break;
                            }
                            wall = SystemTime::now();
                        }
                    }
                }
            }
        };
        // No detached reader or debouncer. Shutdown also cancels a full delivery queue.
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => {}
            () = events_tx.closed() => {}
            () = classify => {}
            () = debounce_events(raw_rx, settled_tx, DEBOUNCE_SETTLE, DEBOUNCE_MAX_WAIT) => {}
            () = hints => {}
        }
    });
    (events_rx, LinkMonitorHandle::new(task))
}

#[cfg(test)]
mod tests {
    use std::{
        future::{pending, ready},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    use super::*;

    fn sample(name: &str) -> NetworkState {
        let mut state = NetworkState::new(Some(name.to_owned()));
        for iface in ["en0", "en1"] {
            state.record(iface, true, true, Some(("192.0.2.1".parse().unwrap(), 24)));
        }
        state
    }

    #[tokio::test(start_paused = true)]
    async fn subscribes_before_silent_baseline_and_coalesces_hints() {
        let (_stop, shutdown) = watch::channel(false);
        let subscribed = Arc::new(AtomicBool::new(false));
        let opened = subscribed.clone();
        let mut hints = None;
        let reads =
            Mutex::new([Ok(sample("en0")), Ok(sample("en0")), Ok(sample("en1"))].into_iter());
        let (mut events, handle) = watch_changes(
            shutdown,
            |tx| {
                hints = Some(tx);
                opened.store(true, Ordering::SeqCst);
                Ok(pending())
            },
            move || {
                assert!(subscribed.load(Ordering::SeqCst));
                ready(
                    reads
                        .lock()
                        .unwrap()
                        .next()
                        .expect("one sample per settled burst"),
                )
            },
        );
        let hints = hints.unwrap();
        for _ in 0..5 {
            hints.try_send(()).unwrap();
        }
        tokio::time::sleep(DEBOUNCE_SETTLE * 2).await;
        assert!(events.try_recv().is_err());
        hints.send(()).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .unwrap(),
            Some(crate::LinkAction::Major.into())
        );
        drop(handle);
        assert_eq!(events.recv().await, None);
        assert!(hints.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn polling_fallback_preserves_last_snapshot_on_error() {
        let (stop, shutdown) = watch::channel(false);
        let reads = Mutex::new(
            [
                Ok(sample("en0")),
                Err(io::Error::other("retry")),
                Ok(sample("en1")),
            ]
            .into_iter(),
        );
        let (mut events, _handle) = watch_changes(
            shutdown,
            |_| Err::<std::future::Pending<_>, _>(io::Error::other("no socket")),
            move || {
                ready(
                    reads
                        .lock()
                        .unwrap()
                        .next()
                        .unwrap_or_else(|| Ok(sample("en1"))),
                )
            },
        );
        assert_eq!(
            tokio::time::timeout(POLL * 3, events.recv()).await.unwrap(),
            Some(crate::LinkAction::Major.into())
        );
        stop.send(true).unwrap();
        assert_eq!(events.recv().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_cancels_classified_event_waiting_for_capacity() {
        let (stop, shutdown) = watch::channel(false);
        let reads = Mutex::new(
            [
                Ok(sample("en0")),
                Ok(sample("en1")),
                Ok(NetworkState::default()),
            ]
            .into_iter(),
        );
        let (mut events, handle) = watch_changes(
            shutdown,
            |_| Ok(ready(Ok(()))),
            move || ready(reads.lock().unwrap().next().unwrap()),
        );
        tokio::time::sleep(POLL * 2 + Duration::from_secs(1)).await;
        stop.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(handle.task.is_finished());
        assert_eq!(events.recv().await, Some(crate::LinkAction::Major.into()));
        assert_eq!(events.recv().await, None);
    }
}
