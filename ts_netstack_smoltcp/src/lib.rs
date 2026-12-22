#![doc = include_str!("../README.md")]
// Requires std all the same: `ts_netstack_smoltcp_core` links `flume`, which has no std-less mode.
#![no_std]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

use core::{borrow::Borrow, time::Duration};

pub extern crate ts_netstack_smoltcp_core as netcore;
pub extern crate ts_netstack_smoltcp_socket as netsock;

use netcore::{Channel, smoltcp};
pub use netcore::{HasChannel, Netstack as CoreStack};
#[cfg(feature = "tokio")]
pub use netsock::ping;
pub use netsock::{CreateSocket, PingError};

mod pipe;
mod run;
#[cfg(feature = "std")]
mod std_clock;
#[cfg(feature = "tun")]
mod tun_rs_device;

pub use pipe::{LossyEgress, WakingPipe, WakingPipeDev, WakingPipeReceiver, WakingPipeSender};
pub use run::{run, run_blocking};
#[cfg(feature = "tun")]
pub use tun_rs_device::{TunRsDevice, TunRsDeviceAsync};

/// A function that yields "now" [`Instant`][smoltcp::time::Instant]s.
///
/// Must be monotonic.
pub type Clock = &'static (dyn Fn() -> smoltcp::time::Instant + Send + Sync);

/// A userspace network stack.
///
/// This is a relatively thin shell around [`CoreStack`] to provide convenience runtime
/// features.
pub struct Netstack<D> {
    core: CoreStack,
    dev: D,
    clock: Clock,
}

/// Convenience function to construct a new network stack around a [`WakingPipeDev`].
///
/// Returns the netstack and the remote end of the pipe (from which outgoing packets
/// can be read and to which incoming packets can be transmitted).
#[cfg(feature = "std")]
pub fn piped(config: netcore::Config) -> (Netstack<WakingPipeDev>, WakingPipe) {
    let (pipe1, pipe2) = WakingPipe::unbounded();

    let dev = WakingPipeDev {
        pipe: pipe1,
        mtu: config.mtu,
        medium: smoltcp::phy::Medium::Ip,
    };

    (Netstack::<WakingPipeDev>::new(dev, config), pipe2)
}

/// Like [`piped`], but the returned end's packets *into* the netstack queue at most `max_packets`
/// packets and `max_bytes` bytes; see [`WakingPipe::ingress_bounded`].
///
/// Feed it with [`WakingPipeSender::try_send`] and drop what it refuses. The netstack's own output
/// is not bounded; [`piped_ingress_bounded_lossy_egress`] bounds it too.
#[cfg(feature = "std")]
pub fn piped_ingress_bounded(
    config: netcore::Config,
    max_packets: usize,
    max_bytes: usize,
) -> (Netstack<WakingPipeDev>, WakingPipe) {
    let (pipe1, pipe2) = WakingPipe::ingress_bounded(max_packets, max_bytes);

    let dev = WakingPipeDev {
        pipe: pipe1,
        mtu: config.mtu,
        medium: smoltcp::phy::Medium::Ip,
    };

    (Netstack::<WakingPipeDev>::new(dev, config), pipe2)
}

/// Like [`piped_ingress_bounded`], but the netstack's output is bounded too and sheds load: a
/// packet the netstack emits while its output queue is full is dropped and counted rather than
/// queued; see [`WakingPipe::ingress_bounded_lossy_egress`].
///
/// Read the output from the returned end's [`rx`](WakingPipe::rx), and the count of dropped
/// packets from [`WakingPipeReceiver::dropped_full`].
#[cfg(feature = "std")]
pub fn piped_ingress_bounded_lossy_egress(
    config: netcore::Config,
    max_packets: usize,
    max_bytes: usize,
    egress: LossyEgress,
) -> (Netstack<WakingPipeDev>, WakingPipe) {
    let (pipe1, pipe2) = WakingPipe::ingress_bounded_lossy_egress(max_packets, max_bytes, egress);

    let dev = WakingPipeDev {
        pipe: pipe1,
        mtu: config.mtu,
        medium: smoltcp::phy::Medium::Ip,
    };

    (Netstack::<WakingPipeDev>::new(dev, config), pipe2)
}

/// Convenience function to create a pair of network stacks connected by a point-to-point
/// in-memory link.
#[cfg(feature = "std")]
pub fn piped_pair(config: netcore::Config) -> (Netstack<WakingPipeDev>, Netstack<WakingPipeDev>) {
    let (pipe1, pipe2) = WakingPipe::unbounded();

    let dev1 = WakingPipeDev {
        pipe: pipe1,
        mtu: config.mtu,
        medium: smoltcp::phy::Medium::Ip,
    };

    let dev2 = WakingPipeDev {
        pipe: pipe2,
        mtu: config.mtu,
        medium: smoltcp::phy::Medium::Ip,
    };

    (
        Netstack::<WakingPipeDev>::new(dev1, config.clone()),
        Netstack::<WakingPipeDev>::new(dev2, config),
    )
}

impl<D> Netstack<D> {
    /// Limit receive work per async poll. Egress continues until idle.
    pub fn set_ingress_budget(&mut self, budget: Option<usize>) {
        self.core.set_ingress_budget(budget);
    }

    /// Report each endpoint that opens or closes; see [`CoreStack::observe_endpoints`].
    pub fn observe_endpoints(
        &mut self,
        observer: impl Fn(netcore::Endpoint, netcore::EndpointChange) + Send + Sync + 'static,
    ) {
        self.core.observe_endpoints(observer);
    }

    /// Construct a new netstack with the given device and configuration.
    ///
    /// Uses [`std::time::Instant`] as a clock.
    #[cfg(feature = "std")]
    pub fn new(dev: D, config: netcore::Config) -> Self {
        Self::with_clock(dev, config, &|| std_clock::CLOCK.now())
    }

    /// Construct a new netstack with the given device, configuration, and clock.
    pub fn with_clock(dev: D, config: netcore::Config, clock: Clock) -> Self {
        Self {
            core: CoreStack::new(config, clock()),
            dev,
            clock,
        }
    }

    /// Run the netstack, driving the internal event loop to consume commands.
    ///
    /// Runs forever, blocking the current thread.
    ///
    /// `poll_delay` is the amount of time to sleep when we're done with I/O and commands to
    /// process: a smaller delay improves latency at the cost of CPU cycles spent polling.
    /// Consider the async methods for an event-driven approach.
    pub fn run_blocking(&mut self, poll_delay: Duration)
    where
        D: smoltcp::phy::Device,
    {
        run_blocking(&mut self.core, &mut self.dev, self.clock, poll_delay)
    }

    /// Spawn the netstack runner in an OS thread.
    #[cfg(feature = "std")]
    pub fn spawn_threaded(mut self, poll_dur: Duration) -> std::thread::JoinHandle<()>
    where
        D: smoltcp::phy::Device + Send + 'static,
    {
        std::thread::spawn(move || self.run_blocking(poll_dur))
    }

    /// Spawn the netstack runner into a tokio task.
    #[cfg(feature = "tokio")]
    pub fn spawn_tokio(mut self) -> tokio::task::JoinHandle<()>
    where
        D: smoltcp::phy::Device + netcore::AsyncWakeDevice + Send + 'static + Unpin,
    {
        tokio::spawn(async move { self.run_tokio().await })
    }

    /// Run the netstack, driving the internal event loop to consume commands.
    ///
    /// Uses [`tokio::time::sleep`] as the sleep implementation.
    #[cfg(feature = "tokio")]
    pub async fn run_tokio(&mut self)
    where
        D: smoltcp::phy::Device + netcore::AsyncWakeDevice + Unpin,
    {
        run(&mut self.core, &mut self.dev, self.clock, |dur| {
            tokio::time::sleep(dur)
        })
        .await
    }

    /// Run the netstack, driving the internal event loop to consume commands.
    ///
    /// The `sleep` function is the runtime-specific sleep implementation. It has the
    /// `Clone` bound for esoteric async type system reasons (the loop needs to call the
    /// function multiple times, but it doesn't want to reason about `&impl AsyncFn`). A
    /// normal closure or async fn ref will satisfy the bound.
    pub async fn run_with_sleep(&mut self, sleep: impl AsyncFn(Duration) + Clone)
    where
        D: smoltcp::phy::Device + netcore::AsyncWakeDevice + Unpin,
    {
        run(&mut self.core, &mut self.dev, self.clock, sleep).await
    }
}

impl<D> HasChannel for Netstack<D> {
    fn borrow_channel(&self) -> impl Borrow<Channel> + Send {
        self.core.borrow_channel()
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        vec::Vec,
    };

    use super::*;

    #[test]
    fn tcp_listener_with_on_drop_fires_when_dropped() {
        let (stack, _pipe) = piped(netcore::Config::default());
        let chan = stack.command_channel();
        let _runner = stack.spawn_threaded(Duration::from_millis(1));

        let fired = Arc::new(AtomicUsize::new(0));
        let fired_clone = Arc::clone(&fired);
        let listener = chan
            .tcp_listen_blocking(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(100, 65, 0, 1),
                8080,
            )))
            .unwrap()
            .with_on_drop(move || {
                fired_clone.fetch_add(1, Ordering::SeqCst);
            });

        assert_eq!(fired.load(Ordering::SeqCst), 0);
        drop(listener);
        assert_eq!(fired.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn tcp_listener_with_on_drop_chains_callbacks() {
        let (stack, _pipe) = piped(netcore::Config::default());
        let chan = stack.command_channel();
        let _runner = stack.spawn_threaded(Duration::from_millis(1));

        // Each callback records its position, so the test sees both that every callback ran and
        // that they ran in attach order.
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (first, second) = (Arc::clone(&order), Arc::clone(&order));
        let listener = chan
            .tcp_listen_blocking(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(100, 65, 0, 1),
                8081,
            )))
            .unwrap()
            .with_on_drop(move || first.lock().unwrap().push(1))
            .with_on_drop(move || second.lock().unwrap().push(2));

        assert!(order.lock().unwrap().is_empty());
        drop(listener);
        assert_eq!(*order.lock().unwrap(), [1, 2]);
    }
}
