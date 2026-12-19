//! `no_std` [`xarxa`](https://crates.io/crates/xarxa) `Driver` adapter for [`wg_proto::Tunnel`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::cell::Cell;
use core::cell::RefCell;
use core::net::SocketAddr;
use wg_proto::Crypto;
use wg_proto::DecapResult;
use wg_proto::EncapResult;
use wg_proto::HANDSHAKE_INIT_SIZE;
use wg_proto::HANDSHAKE_RESP_SIZE;
use wg_proto::Instant;
use wg_proto::ManagedSlice;
use wg_proto::Random;
use wg_proto::TRANSPORT_HEADER_SIZE;
use wg_proto::TRANSPORT_OVERHEAD;
use wg_proto::Tai64n;
use wg_proto::TimerAction;
use wg_proto::Tunnel;
use wg_proto::transport_packet_len;
use xarxa_driver::Capabilities;
use xarxa_driver::Driver;
use xarxa_driver::DriverBuf;
use xarxa_driver::HardwareAddress;
use xarxa_driver::Medium;
use xarxa_driver::RxWanted;

/// Default WireGuard inner MTU.
pub const DEFAULT_MTU: usize = 1420;

/// Default headroom reserved for outer link, IP, and UDP headers.
pub const DEFAULT_OUTER_HEADROOM: usize = 64;

/// Default headroom the driver asks xarxa to leave before an inner IP packet.
pub const DEFAULT_TX_HEADROOM: usize = DEFAULT_OUTER_HEADROOM + TRANSPORT_HEADER_SIZE;

/// Default number of entries in each [`WgQueues`] queue.
pub const DEFAULT_QUEUE_LEN: usize = 4;

/// Buffer size needed for an inner packet of `mtu` bytes plus `outer_headroom`
/// bytes of outer headers.
pub const fn buf_size(mtu: usize, outer_headroom: usize) -> usize {
    outer_headroom.saturating_add(transport_packet_len(mtu))
}

/// Shared queues and time between a [`WgDriver`] and the application.
///
/// The application pushes outer WireGuard datagrams into the ingress queue,
/// drains encrypted packets from the egress queue, and sets the current time
/// before any operation that may transmit. Use it from the same thread as the
/// stack.
pub struct WgQueues<const N: usize = DEFAULT_QUEUE_LEN> {
    ingress: RefCell<Queue<Ingress, N>>,
    egress: RefCell<Queue<Egress, N>>,
    commands: RefCell<Queue<Command, N>>,
    time: Cell<Time>,
    next_deadline: Cell<Option<Instant>>,
}

impl<const N: usize> WgQueues<N> {
    /// Creates empty queues.
    pub const fn new() -> Self {
        Self {
            ingress: RefCell::new(Queue::new()),
            egress: RefCell::new(Queue::new()),
            commands: RefCell::new(Queue::new()),
            time: Cell::new(Time { now: Instant::from_millis(0), tai64n: Tai64n::ZERO }),
            next_deadline: Cell::new(None),
        }
    }

    /// Sets the current time and TAI64N timestamp used by the driver.
    ///
    /// Call before any operation that may transmit, including `Stack::poll` and
    /// inner socket sends. `tai64n` must be fresh for each handshake initiation.
    pub fn set_time(&self, now: Instant, tai64n: Tai64n) {
        self.time.set(Time { now, tai64n });
    }

    /// Queues an outer WireGuard datagram for the driver to process.
    ///
    /// The buffer must come from the same stack's pool. Returns the buffer and
    /// source address if the queue is full.
    pub fn push_ingress(
        &self,
        buf: DriverBuf,
        src: SocketAddr,
    ) -> Result<(), (DriverBuf, SocketAddr)> {
        self.ingress.borrow_mut().push(Ingress { buf, src }).map_err(|item| (item.buf, item.src))
    }

    /// Takes the next encrypted WireGuard packet to send.
    pub fn take_egress(&self) -> Option<Egress> {
        self.egress.borrow_mut().pop()
    }

    /// Sets or clears the endpoint for `peer_idx`.
    ///
    /// Returns `false` if the command queue is full.
    pub fn set_endpoint(&self, peer_idx: usize, addr: Option<SocketAddr>) -> bool {
        self.commands.borrow_mut().push(Command::SetEndpoint { peer_idx, addr }).is_ok()
    }

    /// Enables or disables cookie-based DoS mitigation.
    ///
    /// Returns `false` if the command queue is full.
    pub fn set_under_load(&self, under_load: bool) -> bool {
        self.commands.borrow_mut().push(Command::SetUnderLoad(under_load)).is_ok()
    }

    /// Earliest instant at which the driver's timers may need to run.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.next_deadline.get()
    }

    fn now(&self) -> Instant {
        self.time.get().now
    }

    fn tai64n(&self) -> Tai64n {
        self.time.get().tai64n
    }

    fn pop_ingress(&self) -> Option<Ingress> {
        self.ingress.borrow_mut().pop()
    }

    fn push_egress(&self, item: Egress) -> Result<(), Egress> {
        self.egress.borrow_mut().push(item)
    }

    fn egress_is_full(&self) -> bool {
        self.egress.borrow().is_full()
    }

    fn pop_command(&self) -> Option<Command> {
        self.commands.borrow_mut().pop()
    }

    fn set_next_deadline(&self, deadline: Option<Instant>) {
        self.next_deadline.set(deadline);
    }
}

impl<const N: usize> Default for WgQueues<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// An encrypted WireGuard packet ready to send over the outer UDP socket.
pub struct Egress {
    /// Packet buffer containing the WireGuard datagram.
    pub buf: DriverBuf,
    /// Destination endpoint.
    pub dst: SocketAddr,
    /// Peer index, if known.
    pub peer_idx: Option<usize>,
}

#[derive(Clone, Copy)]
struct Time {
    now: Instant,
    tai64n: Tai64n,
}

struct Ingress {
    buf: DriverBuf,
    src: SocketAddr,
}

#[derive(Clone, Copy)]
enum Command {
    SetEndpoint { peer_idx: usize, addr: Option<SocketAddr> },
    SetUnderLoad(bool),
}

struct Queue<T, const N: usize> {
    items: [Option<T>; N],
    head: usize,
    len: usize,
}

impl<T, const N: usize> Queue<T, N> {
    const fn new() -> Self {
        const { assert!(N > 0, "queue length must be greater than zero") };
        Self { items: [const { None }; N], head: 0, len: 0 }
    }

    fn push(&mut self, item: T) -> Result<(), T> {
        if self.len == N {
            return Err(item);
        }
        let idx = (self.head + self.len) % N;
        self.items[idx] = Some(item);
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.items[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        item
    }

    fn is_full(&self) -> bool {
        self.len == N
    }
}

/// `xarxa` Layer-3 IP driver backed by a [`wg_proto::Tunnel`].
///
/// The driver encrypts inner IP packets in place and queues them for the
/// application to send over an outer UDP socket. Inbound outer datagrams are
/// queued by the application, decrypted in place, and returned to xarxa.
pub struct WgDriver<
    'a,
    C: Crypto,
    R: Random,
    const REPLAY_WORDS: usize = 128,
    const N: usize = DEFAULT_QUEUE_LEN,
> {
    tunnel: Tunnel<'a, C, REPLAY_WORDS>,
    endpoints: ManagedSlice<'a, Option<SocketAddr>>,
    rng: R,
    queues: &'a WgQueues<N>,
    control_buf: Option<DriverBuf>,
    mtu: usize,
    tx_headroom: usize,
}

impl<'a, C: Crypto, R: Random, const REPLAY_WORDS: usize, const N: usize>
    WgDriver<'a, C, R, REPLAY_WORDS, N>
{
    /// Creates a driver wrapping `tunnel`.
    ///
    /// `endpoints` holds one optional endpoint per peer. The driver updates an
    /// entry when an authenticated packet arrives from a new source address.
    pub fn new(
        tunnel: Tunnel<'a, C, REPLAY_WORDS>,
        endpoints: ManagedSlice<'a, Option<SocketAddr>>,
        rng: R,
        queues: &'a WgQueues<N>,
    ) -> Self {
        Self {
            tunnel,
            endpoints,
            rng,
            queues,
            control_buf: None,
            mtu: DEFAULT_MTU,
            tx_headroom: DEFAULT_TX_HEADROOM,
        }
    }

    /// Sets the inner MTU reported to xarxa.
    pub fn with_mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }

    /// Sets the headroom requested before each inner IP packet.
    ///
    /// Clamped to at least [`TRANSPORT_HEADER_SIZE`]. The default is
    /// [`DEFAULT_TX_HEADROOM`].
    pub fn with_tx_headroom(mut self, headroom: usize) -> Self {
        self.tx_headroom = headroom.max(TRANSPORT_HEADER_SIZE);
        self
    }

    fn endpoint(&self, peer_idx: usize) -> Option<SocketAddr> {
        self.endpoints.get(peer_idx).copied().flatten()
    }

    fn update_endpoint(&mut self, peer_idx: usize, src: SocketAddr) {
        if let Some(slot) = self.endpoints.get_mut(peer_idx) {
            *slot = Some(src);
        }
    }

    fn drain_commands(&mut self) {
        while let Some(cmd) = self.queues.pop_command() {
            match cmd {
                Command::SetEndpoint { peer_idx, addr } => {
                    if let Some(slot) = self.endpoints.get_mut(peer_idx) {
                        *slot = addr;
                    }
                }
                Command::SetUnderLoad(under_load) => self.tunnel.set_under_load(under_load),
            }
        }
    }

    fn update_deadline(&self) {
        self.queues.set_next_deadline(self.tunnel.next_deadline());
    }

    fn outer_headroom(&self) -> usize {
        self.tx_headroom.saturating_sub(TRANSPORT_HEADER_SIZE)
    }

    fn control_offset(&self, buf: &DriverBuf, needed: usize) -> Option<usize> {
        let outer = self.outer_headroom();
        if buf.capacity() >= outer.saturating_add(needed) {
            Some(outer)
        } else if buf.capacity() >= needed {
            Some(0)
        } else {
            None
        }
    }

    fn push_egress(&self, item: Egress) {
        let _ = self.queues.push_egress(item);
    }

    fn poll_timers(&mut self, now: Instant) {
        while let Some(ev) = self.tunnel.poll_timers(now) {
            match ev.action {
                TimerAction::SendHandshakeInitiation => {
                    if self.queues.egress_is_full() || !self.initiate_handshake(ev.peer_idx, now) {
                        break;
                    }
                }
                TimerAction::SendKeepalive => {
                    if self.queues.egress_is_full() || !self.send_keepalive(ev.peer_idx, now) {
                        break;
                    }
                }
                TimerAction::ZeroKeys => {}
            }
        }
        self.update_deadline();
    }

    fn initiate_handshake(&mut self, peer_idx: usize, now: Instant) -> bool {
        let Some(dst) = self.endpoint(peer_idx) else { return false };
        let Some(mut buf) = self.control_buf.take() else { return false };
        let Some(offset) = self.control_offset(&buf, HANDSHAKE_INIT_SIZE) else {
            self.control_buf = Some(buf);
            return false;
        };
        let tai = self.queues.tai64n();
        let result = {
            let storage = buf.storage_mut();
            self.tunnel.initiate_handshake(
                peer_idx,
                now,
                tai,
                &mut self.rng,
                &mut storage[offset..offset + HANDSHAKE_INIT_SIZE],
            )
        };
        match result {
            Ok(len) => {
                buf.reserve(offset);
                buf.set_len(len);
                self.push_egress(Egress { buf, dst, peer_idx: Some(peer_idx) });
                true
            }
            Err(_) => {
                self.control_buf = Some(buf);
                false
            }
        }
    }

    fn initiate_handshake_with_buf(
        &mut self,
        peer_idx: usize,
        now: Instant,
        mut buf: DriverBuf,
    ) -> bool {
        let Some(dst) = self.endpoint(peer_idx) else {
            buf.fill(0);
            return false;
        };
        let headroom = buf.headroom();
        let offset = headroom.saturating_sub(TRANSPORT_HEADER_SIZE);
        let offset = if buf.capacity() >= offset.saturating_add(HANDSHAKE_INIT_SIZE) {
            offset
        } else if buf.capacity() >= HANDSHAKE_INIT_SIZE {
            0
        } else {
            buf.fill(0);
            return false;
        };
        buf.fill(0);
        let tai = self.queues.tai64n();
        let result = {
            let storage = buf.storage_mut();
            self.tunnel.initiate_handshake(
                peer_idx,
                now,
                tai,
                &mut self.rng,
                &mut storage[offset..offset + HANDSHAKE_INIT_SIZE],
            )
        };
        match result {
            Ok(len) => {
                buf.reserve(offset);
                buf.set_len(len);
                self.push_egress(Egress { buf, dst, peer_idx: Some(peer_idx) });
                true
            }
            Err(_) => {
                buf.fill(0);
                false
            }
        }
    }

    fn send_keepalive(&mut self, peer_idx: usize, now: Instant) -> bool {
        let Some(dst) = self.endpoint(peer_idx) else { return false };
        let Some(mut buf) = self.control_buf.take() else { return false };
        let Some(offset) = self.control_offset(&buf, TRANSPORT_OVERHEAD) else {
            self.control_buf = Some(buf);
            return false;
        };
        let result = {
            let storage = buf.storage_mut();
            self.tunnel.encapsulate_keepalive(peer_idx, &mut storage[offset..], now)
        };
        match result {
            Ok(EncapResult::SendPacket { len, .. }) => {
                buf.reserve(offset);
                buf.set_len(len);
                self.push_egress(Egress { buf, dst, peer_idx: Some(peer_idx) });
                true
            }
            Ok(EncapResult::NeedsHandshake { .. }) => {
                self.control_buf = Some(buf);
                true
            }
            Err(_) => {
                self.control_buf = Some(buf);
                false
            }
        }
    }
}

impl<'a, C: Crypto, R: Random, const REPLAY_WORDS: usize, const N: usize> Driver
    for WgDriver<'a, C, R, REPLAY_WORDS, N>
{
    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.tx_headroom = self.tx_headroom;
        caps
    }

    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ip
    }

    fn rx_wanted(&mut self) -> RxWanted {
        let starved = self.control_buf.is_none();
        RxWanted { count: starved as usize, starved }
    }

    fn rx_give(&mut self, buf: DriverBuf) {
        if self.control_buf.is_none() {
            self.control_buf = Some(buf);
        }
    }

    fn receive(&mut self) -> Option<DriverBuf> {
        self.drain_commands();
        let now = self.queues.now();
        self.poll_timers(now);

        loop {
            let Some(Ingress { mut buf, src }) = self.queues.pop_ingress() else {
                self.update_deadline();
                return None;
            };
            let headroom = buf.headroom();
            let datagram_len = buf.len();
            let (src_bytes, src_len) = encode_src(src);
            let mut reply_stack = [0u8; HANDSHAKE_RESP_SIZE];
            let (result, reply_offset) = {
                let storage = buf.storage_mut();
                let (before, after) = storage.split_at_mut(headroom + datagram_len);
                let datagram = &mut before[headroom..];
                if after.len() >= HANDSHAKE_RESP_SIZE {
                    let res = self.tunnel.decapsulate_in_place(
                        datagram,
                        &src_bytes[..src_len],
                        now,
                        &mut self.rng,
                        after,
                    );
                    (res, Some(headroom + datagram_len))
                } else {
                    let res = self.tunnel.decapsulate_in_place(
                        datagram,
                        &src_bytes[..src_len],
                        now,
                        &mut self.rng,
                        &mut reply_stack,
                    );
                    (res, None)
                }
            };
            match result {
                Ok(DecapResult::InnerPacket { peer_idx, offset, len }) => {
                    self.update_endpoint(peer_idx, src);
                    buf.reserve(headroom + offset);
                    buf.set_len(len);
                    self.update_deadline();
                    return Some(buf);
                }
                Ok(DecapResult::Keepalive { peer_idx }) => {
                    self.update_endpoint(peer_idx, src);
                }
                Ok(DecapResult::SendReply { peer_idx, len }) => {
                    if let Some(idx) = peer_idx {
                        self.update_endpoint(idx, src);
                    }
                    if let Some(off) = reply_offset {
                        buf.reserve(off);
                        buf.set_len(len);
                    } else {
                        buf.storage_mut()[..len].copy_from_slice(&reply_stack[..len]);
                        buf.reserve(0);
                        buf.set_len(len);
                    }
                    self.push_egress(Egress { buf, dst: src, peer_idx });
                }
                Ok(DecapResult::Done) => {}
                Err(_) => {}
            }
        }
    }

    fn can_transmit(&mut self) -> bool {
        !self.queues.egress_is_full()
    }

    fn transmit(&mut self, mut buf: DriverBuf) -> Result<(), DriverBuf> {
        self.drain_commands();
        let now = self.queues.now();
        let ip_len = buf.len();
        if ip_len == 0 {
            self.update_deadline();
            return Ok(());
        }
        let headroom = buf.headroom();
        if headroom < TRANSPORT_HEADER_SIZE {
            buf.fill(0);
            self.update_deadline();
            return Ok(());
        }
        let start = headroom - TRANSPORT_HEADER_SIZE;
        let wire_len = transport_packet_len(ip_len);
        let Some(end) = start.checked_add(wire_len) else {
            buf.fill(0);
            self.update_deadline();
            return Ok(());
        };
        if end > buf.capacity() {
            buf.fill(0);
            self.update_deadline();
            return Ok(());
        }
        let result = {
            let storage = buf.storage_mut();
            self.tunnel.encapsulate_in_place(&mut storage[start..end], ip_len, now)
        };
        match result {
            Ok(EncapResult::SendPacket { peer_idx, len, .. }) => {
                if let Some(dst) = self.endpoint(peer_idx) {
                    buf.reserve(start);
                    buf.set_len(len);
                    self.push_egress(Egress { buf, dst, peer_idx: Some(peer_idx) });
                } else {
                    buf.fill(0);
                }
            }
            Ok(EncapResult::NeedsHandshake { peer_idx }) => {
                self.initiate_handshake_with_buf(peer_idx, now, buf);
            }
            Err(_) => {
                buf.fill(0);
            }
        }
        self.update_deadline();
        Ok(())
    }
}

fn encode_src(addr: SocketAddr) -> ([u8; 18], usize) {
    let mut out = [0u8; 18];
    match addr {
        SocketAddr::V4(v4) => {
            out[..4].copy_from_slice(&v4.ip().octets());
            out[4..6].copy_from_slice(&v4.port().to_be_bytes());
            (out, 6)
        }
        SocketAddr::V6(v6) => {
            out[..16].copy_from_slice(&v6.ip().octets());
            out[16..18].copy_from_slice(&v6.port().to_be_bytes());
            (out, 18)
        }
    }
}

#[cfg(feature = "std")]
pub use std_impl::SystemRandom;

#[cfg(feature = "std")]
mod std_impl {
    use wg_proto::Random;
    use wg_proto::RandomError;

    /// OS-backed CSPRNG.
    pub struct SystemRandom;

    impl Random for SystemRandom {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            getrandom::fill(dest).map_err(|_| RandomError)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_pushes_and_pops_in_order() {
        let mut q = Queue::<u32, 2>::new();
        assert_eq!(q.pop(), None);
        assert_eq!(q.push(1), Ok(()));
        assert_eq!(q.push(2), Ok(()));
        assert_eq!(q.push(3), Err(3));
        assert!(q.is_full());
        assert_eq!(q.pop(), Some(1));
        assert_eq!(q.push(3), Ok(()));
        assert_eq!(q.pop(), Some(2));
        assert_eq!(q.pop(), Some(3));
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn queues_report_full_ingress() {
        let queues = WgQueues::<1>::new();
        let src = SocketAddr::from(([10, 0, 0, 1], 51820));
        static POOL: xarxa::StaticPool<128, 2> = xarxa::StaticPool::new();
        let buf = xarxa::Pool::alloc(&POOL).unwrap();
        assert!(queues.push_ingress(buf, src).is_ok());
        let buf = xarxa::Pool::alloc(&POOL).unwrap();
        let err = queues.push_ingress(buf, src).unwrap_err();
        assert_eq!(err.1, src);
    }

    #[test]
    fn commands_report_full() {
        let queues = WgQueues::<1>::new();
        assert!(queues.set_under_load(true));
        assert!(!queues.set_under_load(false));
    }

    #[test]
    fn set_time_updates_now_and_tai64n() {
        let queues = WgQueues::<4>::new();
        let now = Instant::from_millis(1234);
        let tai = Tai64n::from_unix(1, 0);
        queues.set_time(now, tai);
        assert_eq!(queues.now(), now);
        assert_eq!(queues.tai64n(), tai);
    }

    #[test]
    fn encode_src_distinguishes_versions_and_ports() {
        let v4 = SocketAddr::from(([10, 0, 0, 1], 51820));
        let v6 = SocketAddr::from(([0xfd00, 0, 0, 0, 0, 0, 0, 1], 51820));
        let (a, alen) = encode_src(v4);
        let (b, blen) = encode_src(v6);
        assert_eq!(alen, 6);
        assert_eq!(blen, 18);
        assert_ne!(&a[..alen], &b[..blen]);
        let (c, clen) = encode_src(SocketAddr::from(([10, 0, 0, 1], 51821)));
        assert_ne!(&a[..alen], &c[..clen]);
    }
}
