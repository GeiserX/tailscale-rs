//! A lossy egress queue holds a bounded number of packets and bytes, drops and counts what does
//! not fit, and never makes the netstack wait.
//!
//! Go's netstack writes each outbound packet into a 512-slot queue and drops it with
//! `ErrNoBufferSpace` when the queue is full, rather than wait: the goroutine that drains the
//! queue can be the one producing the reply (wgengine/netstack/link_endpoint.go:67-85,
//! netstack.go:435). These tests follow wgengine/netstack/queue_liveness_test.go:93-136
//! (`TestLoopbackReplyWithFullQueue`) and :334-373 (`TestUDPWriteWithFullQueue`).
//!
//! Every scenario runs on its own thread under a watchdog. A device that blocks on a full queue
//! cannot be rescued by a timeout on the same thread, so on a deadline the watchdog drops the
//! reader, which ends any blocking send, and fails the test.
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
    thread,
    time::{Duration, Instant as StdInstant},
};

use bytes::Bytes;
use futures_util::FutureExt;
use ts_netstack_smoltcp::{
    CoreStack, CreateSocket, HasChannel, LossyEgress, WakingPipe, WakingPipeDev,
    WakingPipeReceiver, WakingPipeSender,
    netcore::{
        self, AsyncWakeDevice,
        smoltcp::{
            phy::{Device, Medium, TxToken},
            time::Instant,
        },
    },
};

const LOCAL: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const DEADLINE: Duration = Duration::from_secs(20);

/// The caller's end of the egress direction, shared with the watchdog so it can drop it.
#[derive(Clone)]
struct Reader(Arc<Mutex<Option<WakingPipeReceiver>>>);

impl Reader {
    fn with<R>(&self, f: impl FnOnce(&mut WakingPipeReceiver) -> R) -> R {
        f(self
            .0
            .lock()
            .unwrap()
            .as_mut()
            .expect("the watchdog dropped the reader"))
    }

    fn take(&self) -> Option<Bytes> {
        self.with(|rx| rx.try_recv())
    }

    fn dropped(&self) -> u64 {
        self.with(|rx| rx.dropped_full())
    }

    fn ready(&self) -> bool {
        self.with(|rx| rx.rx_ready())
    }

    /// Wait for an observed state, failing at the deadline.
    fn until(&self, what: &str, mut cond: impl FnMut(&Self) -> bool) {
        let end = StdInstant::now() + DEADLINE;
        while !cond(self) {
            assert!(StdInstant::now() < end, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Run `scenario` on its own thread. If it does not finish by the deadline, drop the reader (so a
/// device blocked on a full queue returns) and fail.
fn watched<T: Send + 'static>(
    rx: WakingPipeReceiver,
    scenario: impl FnOnce(Reader) -> T + Send + 'static,
) -> T {
    let reader = Reader(Arc::new(Mutex::new(Some(rx))));
    let (done_tx, done_rx) = mpsc::channel();
    let thread = {
        let reader = reader.clone();
        thread::spawn(move || {
            let out = scenario(reader);
            let _sent = done_tx.send(());
            out
        })
    };
    match done_rx.recv_timeout(DEADLINE + Duration::from_secs(10)) {
        // Finished, or failed an assertion (which drops the sender): report the scenario's result.
        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => thread
            .join()
            .unwrap_or_else(|e| std::panic::resume_unwind(e)),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // Never wait on the stalled thread, even if the failure is unrelated to send.
            if let Ok(mut rx) = reader.0.try_lock() {
                rx.take();
            }
            panic!("the netstack device stalled on a full egress queue");
        }
    }
}

fn lossy(
    max_packets: usize,
    max_bytes: usize,
    on_drop: Option<fn()>,
) -> (WakingPipeDev, WakingPipe) {
    let mut egress = LossyEgress::new(max_packets, max_bytes);
    egress.on_drop = on_drop;
    let (device, caller) = WakingPipe::ingress_bounded_lossy_egress(16, 16 * 1280, egress);
    (
        WakingPipeDev {
            pipe: device,
            medium: Medium::Ip,
            mtu: 1280,
        },
        caller,
    )
}

/// Emit one frame of `len` bytes tagged with `tag` through a real smoltcp TX token, and return
/// what the token's closure returned.
fn emit(dev: &mut WakingPipeDev, len: usize, tag: u32) -> u32 {
    dev.transmit(Instant::from_millis(0))
        .expect("a connected device can always transmit")
        .consume(len, |buf| {
            buf[..4].copy_from_slice(&tag.to_be_bytes());
            tag
        })
}

fn tag(buf: &[u8]) -> u32 {
    u32::from_be_bytes(buf[..4].try_into().unwrap())
}

static FIFO_DROPS: AtomicUsize = AtomicUsize::new(0);
fn fifo_drop() {
    FIFO_DROPS.fetch_add(1, Ordering::Relaxed);
}

/// Past the packet limit, the queue keeps the oldest packets in order, drops each newer one, counts
/// it once (per pipe and through `on_drop`), and still returns the closure's result.
#[test]
fn full_queue_keeps_a_fifo_prefix_and_counts_each_drop() {
    let (mut dev, caller) = lossy(4, usize::MAX, Some(fifo_drop));
    watched(caller.rx, move |reader| {
        for i in 0..10 {
            assert_eq!(emit(&mut dev, 64, i), i, "the closure result comes back");
        }
        assert_eq!(reader.dropped(), 6);
        assert_eq!(FIFO_DROPS.load(Ordering::Relaxed), 6);
        for i in 0..4 {
            assert_eq!(tag(&reader.take().expect("the oldest four are kept")), i);
        }
        assert!(reader.take().is_none(), "nothing past the limit was kept");

        // Draining frees the slots again.
        for i in 10..14 {
            emit(&mut dev, 64, i);
        }
        assert_eq!(reader.dropped(), 6);
        for i in 10..14 {
            assert_eq!(tag(&reader.take().unwrap()), i);
        }
    });
}

/// The byte limit applies on its own, with free slots, and is given back as packets are read.
#[test]
fn byte_limit_is_independent_of_the_packet_limit() {
    let (mut dev, caller) = lossy(100, 3000, None);
    watched(caller.rx, move |reader| {
        emit(&mut dev, 1000, 0);
        emit(&mut dev, 1000, 1);
        assert_eq!(emit(&mut dev, 1001, 2), 2);
        assert_eq!(reader.dropped(), 1, "would be 3001 bytes queued");
        emit(&mut dev, 1000, 3);
        assert_eq!(reader.dropped(), 1, "exactly at the limit fits");
        emit(&mut dev, 4, 4);
        assert_eq!(reader.dropped(), 2);

        assert_eq!(tag(&reader.take().unwrap()), 0);
        emit(&mut dev, 1000, 5);
        assert_eq!(reader.dropped(), 2, "reading a packet gives its bytes back");
        let kept: Vec<u32> = std::iter::from_fn(|| reader.take())
            .map(|b| tag(&b))
            .collect();
        assert_eq!(kept, [1, 3, 5]);
    });
}

/// A refused packet holds no charge: after many refusals the whole budget is usable again.
#[test]
fn refusals_leak_no_budget() {
    let (mut dev, caller) = lossy(1, 1000, None);
    watched(caller.rx, move |reader| {
        emit(&mut dev, 10, 0);
        for i in 1..=1000 {
            emit(&mut dev, 10, i);
        }
        assert_eq!(reader.dropped(), 1000);
        assert_eq!(tag(&reader.take().unwrap()), 0);

        emit(&mut dev, 1000, 7);
        assert_eq!(
            reader.dropped(),
            1000,
            "the whole byte budget is free again"
        );
        assert_eq!(reader.take().unwrap().len(), 1000);
    });
}

/// The device end is public. Clones and direct sends share the token's limits, and
/// each receive API must refund the same budget exactly once.
#[test]
fn direct_sends_and_all_dequeue_paths_share_the_budget() {
    let (mut dev, caller) = lossy(1, 64, None);
    watched(caller.rx, move |reader| {
        let tx = dev.pipe.tx.clone();
        tx.send(&[0; 65]);
        assert_eq!(reader.dropped(), 1);
        assert!(!reader.ready());

        emit(&mut dev, 4, 1);
        tx.send(&[0; 4]);
        assert_eq!(tx.send_async(&[0; 4]).now_or_never(), Some(()));
        assert!(!tx.try_send(&[0; 4]));
        assert!(!tx.try_send_deferred(&[0; 4]));
        tx.notify_receive();
        assert_eq!(reader.dropped(), 5);
        assert!(reader.ready());
        assert_eq!(tag(&reader.with(|rx| rx.recv().unwrap())), 1);

        assert_eq!(tx.send_async(&[2; 64]).now_or_never(), Some(()));
        let frame = reader.with(|rx| rx.recv_async().now_or_never().unwrap().unwrap());
        assert_eq!(&frame[..], &[2; 64]);
        emit(&mut dev, 64, 3);
        assert_eq!(tag(&reader.take().unwrap()), 3);
        assert_eq!(reader.dropped(), 5);
    });
}

static GONE_DROPS: AtomicUsize = AtomicUsize::new(0);
fn gone_drop() {
    GONE_DROPS.fetch_add(1, Ordering::Relaxed);
}

/// A packet emitted after the reader is gone is discarded without counting as a full-queue drop,
/// even when the queue was full when the reader went away.
#[test]
fn disconnect_is_not_a_full_queue_drop() {
    // Exercise both a failed byte reservation and a charged send to a closed channel.
    for max_bytes in [64, 128] {
        let (mut dev, caller) = lossy(1, max_bytes, Some(gone_drop));
        watched(caller.rx, move |reader| {
            emit(&mut dev, 64, 0);
            let token = dev.transmit(Instant::from_millis(0)).unwrap();
            reader.0.lock().unwrap().take();
            assert_eq!(token.consume(64, |_| 9), 9, "the closure still runs");
            assert!(!dev.pipe.tx.tx_ready());
            assert!(dev.transmit(Instant::from_millis(0)).is_none());
        });
    }
    assert_eq!(GONE_DROPS.load(Ordering::Relaxed), 0);
}

/// A full egress queue leaves the device ready: smoltcp's async driver only receives when the
/// device can also transmit, so a device that reported "not ready" here would stop all input.
#[test]
fn full_egress_queue_keeps_the_device_ready() {
    let (mut dev, caller) = lossy(1, usize::MAX, None);
    watched(caller.rx, move |reader| {
        let mut cx = Context::from_waker(Waker::noop());
        emit(&mut dev, 64, 0);
        emit(&mut dev, 64, 1);
        assert_eq!(reader.dropped(), 1, "the queue is full");

        assert!(Pin::new(&mut dev).poll_tx(&mut cx).is_ready());
        assert!(caller.tx.try_send(&[0; 20]));
        assert_eq!(Pin::new(&mut dev).poll_rx(&mut cx), Poll::Ready(()));
        assert!(dev.receive(Instant::from_millis(0)).is_some());
        assert!(reader.ready(), "the queued packet is untouched");
    });
}

/// An ACK to an unbound port generates a synchronous reset on the receive path
/// (Go `queueTestACK`, wgengine/netstack/queue_liveness_test.go:63-79).
fn ack(src_port: u16) -> [u8; 40] {
    use netcore::smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, TcpSeqNumber};

    let mut frame = [0; 40];
    let mut ip = Ipv4Packet::new_unchecked(&mut frame[..]);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(40);
    ip.set_hop_limit(64);
    ip.set_next_header(IpProtocol::Tcp);
    ip.set_src_addr(PEER);
    ip.set_dst_addr(LOCAL);
    ip.fill_checksum();

    let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
    tcp.set_src_port(src_port);
    tcp.set_dst_port(54321);
    tcp.set_header_len(20);
    tcp.set_ack(true);
    tcp.set_ack_number(TcpSeqNumber(1));
    tcp.set_window_len(u16::MAX);
    tcp.fill_checksum(&PEER.into(), &LOCAL.into());
    frame
}

fn is_reset_to(frame: &[u8], port: u16) -> bool {
    frame.len() >= 40
        && frame[9] == 6
        && frame[22..24] == port.to_be_bytes()
        && frame[33] & 0x04 != 0
}

fn stack() -> CoreStack {
    let mut stack = CoreStack::new(
        netcore::Config {
            mtu: 1280,
            ..Default::default()
        },
        Instant::from_millis(0),
    );
    assert!(stack.direct_set_ips([IpAddr::V4(LOCAL)]));
    stack
}

/// A reply generated while the queue is full is dropped, the queued packet survives, and the stack
/// keeps receiving: once the queue drains, the next reply goes out before anything is closed.
///
/// Go `TestLoopbackReplyWithFullQueue`, queue_liveness_test.go:93-136.
#[test]
fn reply_into_a_full_queue_is_dropped_and_receive_continues() {
    let (mut dev, caller) = lossy(1, usize::MAX, None);
    let tx: WakingPipeSender = caller.tx;
    watched(caller.rx, move |reader| {
        let mut stack = stack();
        // A packet that is not the stack's fills the one slot.
        emit(&mut dev, 4, 0xfeed_f00d);

        assert!(tx.try_send(&ack(1000)));
        stack.poll_device_io(Instant::from_millis(1), &mut dev);
        assert_eq!(reader.dropped(), 1, "the reset found the queue full");
        assert_eq!(
            tag(&reader.take().unwrap()),
            0xfeed_f00d,
            "the filler survives"
        );
        assert!(reader.take().is_none());

        assert!(tx.try_send(&ack(1001)));
        stack.poll_device_io(Instant::from_millis(2), &mut dev);
        let reset = reader
            .take()
            .expect("a fresh reset once the queue has room");
        assert!(
            is_reset_to(&reset, 1001),
            "reply is not a TCP reset to 1001"
        );
        assert_eq!(reader.dropped(), 1);
    });
}

/// UDP writes into a full queue succeed for the application and the packet is lost, as Go's do;
/// later writes on the same flow go out once there is room.
///
/// Go `TestUDPWriteWithFullQueue`, queue_liveness_test.go:334-373.
#[test]
fn udp_writes_into_a_full_queue_succeed_and_the_flow_continues() {
    let (mut dev, caller) = lossy(1, usize::MAX, None);
    let mut stack = stack();
    let channel = stack.command_channel();
    let stop = Arc::new(AtomicBool::new(false));
    let driver = {
        let stop = stop.clone();
        thread::spawn(move || {
            let start = StdInstant::now();
            let now = || Instant::from_micros(start.elapsed().as_micros() as i64);
            while !stop.load(Ordering::Relaxed) {
                stack.poll_device_io(now(), &mut dev);
                if let Ok(cmd) = stack.wait_for_cmd_blocking(Some(Duration::from_millis(1))) {
                    stack.process_one_cmd(cmd);
                    stack.process_cmds();
                }
            }
        })
    };
    watched(caller.rx, move |reader| {
        let socket = channel
            .udp_bind_blocking(SocketAddr::new(IpAddr::V4(LOCAL), 1000))
            .unwrap();
        let to = SocketAddr::new(IpAddr::V4(PEER), 2000);
        let payload = |frame: Bytes| frame[28..].to_vec();

        socket.send_to_blocking(to, &[0]).unwrap();
        reader.until("the first datagram", Reader::ready);
        socket.send_to_blocking(to, &[1]).unwrap();
        reader.until("the second datagram to be dropped", |r| r.dropped() == 1);
        assert_eq!(payload(reader.take().unwrap()), [0]);
        assert!(reader.take().is_none());

        socket.send_to_blocking(to, &[2]).unwrap();
        reader.until("the third datagram", Reader::ready);
        assert_eq!(payload(reader.take().unwrap()), [2]);
        assert_eq!(reader.dropped(), 1);
    });
    stop.store(true, Ordering::Relaxed);
    driver.join().unwrap();
}
