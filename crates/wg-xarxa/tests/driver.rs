use core::net::Ipv4Addr;
use core::net::SocketAddr;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use wg_proto::AllowedIp;
use wg_proto::COOKIE_REPLY_SIZE;
use wg_proto::Crypto;
use wg_proto::DecapResult;
use wg_proto::EncapResult;
use wg_proto::HANDSHAKE_INIT_SIZE;
use wg_proto::HANDSHAKE_RESP_SIZE;
use wg_proto::Instant;
use wg_proto::ManagedSlice;
use wg_proto::Peer;
use wg_proto::PeerConfig;
use wg_proto::PublicKey;
use wg_proto::Random;
use wg_proto::RandomError;
use wg_proto::SecretKey;
use wg_proto::SoftwareCrypto;
use wg_proto::TRANSPORT_OVERHEAD;
use wg_proto::Tai64n;
use wg_proto::Tunnel;
use wg_proto::wire::MSG_COOKIE_REPLY;
use wg_xarxa::WgDriver;
use wg_xarxa::WgQueues;
use xarxa::Pool;
use xarxa::Stack;
use xarxa::StaticPool;
use xarxa::driver::Capabilities;
use xarxa::driver::Driver;
use xarxa::driver::DriverBuf;
use xarxa::driver::HardwareAddress;
use xarxa::driver::Medium;
use xarxa::driver::RxWanted;
use xarxa::iface::IfaceHandle;
use xarxa::udp::UdpHandle;
use xarxa::wire::IpAddr;
use xarxa::wire::IpCidr;
use xarxa::wire::ListenSocketAddr;

struct TestRng(u8);

impl Random for TestRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        for byte in dest {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

fn make_tunnels<'a>() -> (Tunnel<'a, SoftwareCrypto, 4>, Tunnel<'a, SoftwareCrypto, 4>) {
    let mut crypto_a = SoftwareCrypto;
    let priv_a = SecretKey::from([0x11; 32]);
    let pub_b = PublicKey(crypto_a.public_key(&[0x22; 32]));
    let peer_a = Peer::new(
        &mut crypto_a,
        &priv_a,
        PeerConfig {
            public_key: pub_b,
            preshared_key: None,
            allowed_ips: ManagedSlice::Owned(vec![AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 2), 32)]),
            persistent_keepalive: None,
        },
    )
    .unwrap();
    let tun_a = Tunnel::new(crypto_a, priv_a, ManagedSlice::Owned(vec![peer_a]));

    let mut crypto_b = SoftwareCrypto;
    let priv_b = SecretKey::from([0x22; 32]);
    let pub_a = PublicKey(crypto_b.public_key(&[0x11; 32]));
    let peer_b = Peer::new(
        &mut crypto_b,
        &priv_b,
        PeerConfig {
            public_key: pub_a,
            preshared_key: None,
            allowed_ips: ManagedSlice::Owned(vec![AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 1), 32)]),
            persistent_keepalive: None,
        },
    )
    .unwrap();
    let tun_b = Tunnel::new(crypto_b, priv_b, ManagedSlice::Owned(vec![peer_b]));
    (tun_a, tun_b)
}

fn complete_handshake(
    tun_a: &mut Tunnel<'_, SoftwareCrypto, 4>,
    tun_b: &mut Tunnel<'_, SoftwareCrypto, 4>,
    rng_a: &mut impl Random,
    rng_b: &mut impl Random,
    now: Instant,
) {
    let mut init = [0u8; HANDSHAKE_INIT_SIZE];
    tun_a.initiate_handshake(0, now, Tai64n::from_unix(1, 0), rng_a, &mut init).unwrap();
    let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
    tun_b.decapsulate_in_place(&mut init, b"a", now, rng_b, &mut resp).unwrap();
    let mut confirm = [0u8; HANDSHAKE_RESP_SIZE];
    tun_a.decapsulate_in_place(&mut resp, b"b", now, rng_a, &mut confirm).unwrap();
    let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
    tun_b
        .decapsulate_in_place(&mut confirm[..TRANSPORT_OVERHEAD], b"a", now, rng_b, &mut unused)
        .unwrap();
}

type RxQueue = Rc<RefCell<VecDeque<Vec<u8>>>>;
type TxQueue = Rc<RefCell<Vec<Vec<u8>>>>;

type StackSetup<'a> = (Stack<'a>, IfaceHandle, IfaceHandle, UdpHandle, UdpHandle, RxQueue, TxQueue);

struct MockDriver {
    rx: RxQueue,
    tx: TxQueue,
    rx_buf: Option<DriverBuf>,
}

impl MockDriver {
    fn new() -> (Self, RxQueue, TxQueue) {
        let rx = Rc::new(RefCell::new(VecDeque::new()));
        let tx = Rc::new(RefCell::new(Vec::new()));
        (Self { rx: rx.clone(), tx: tx.clone(), rx_buf: None }, rx, tx)
    }
}

impl Driver for MockDriver {
    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }

    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ip
    }

    fn rx_wanted(&mut self) -> RxWanted {
        let starved = self.rx_buf.is_none();
        RxWanted { count: starved as usize, starved }
    }

    fn rx_give(&mut self, buf: DriverBuf) {
        self.rx_buf = Some(buf);
    }

    fn receive(&mut self) -> Option<DriverBuf> {
        self.rx_buf.as_ref()?;
        let frame = self.rx.borrow_mut().pop_front()?;
        let mut buf = self.rx_buf.take().unwrap();
        buf.set_len(frame.len());
        buf.copy_from_slice(&frame);
        Some(buf)
    }

    fn can_transmit(&mut self) -> bool {
        true
    }

    fn transmit(&mut self, buf: DriverBuf) -> Result<(), DriverBuf> {
        self.tx.borrow_mut().push(buf.to_vec());
        Ok(())
    }
}

fn setup_stack<'a>(
    driver: WgDriver<'a, SoftwareCrypto, TestRng, 4, 4>,
    pool: &'static mut StaticPool<1536, 32>,
) -> StackSetup<'a> {
    let mut stack = Stack::new(pool, 0x1234_5678);
    let (mock, rx, tx) = MockDriver::new();
    let outer_iface = stack.add_iface(Box::new(mock)).unwrap();
    stack.iface(outer_iface).set_ip_addrs([IpCidr::new(IpAddr::v4(192, 0, 2, 1), 24)]).unwrap();
    let wg_iface = stack.add_iface(Box::new(driver)).unwrap();
    stack.iface(wg_iface).set_ip_addrs([IpCidr::new(IpAddr::v4(10, 0, 0, 1), 24)]).unwrap();
    let outer_udp = stack.add_udp_socket().unwrap();
    stack.udp_socket(outer_udp).bind(51820, ListenSocketAddr::UNSPECIFIED).unwrap();
    let inner_udp = stack.add_udp_socket().unwrap();
    stack.udp_socket(inner_udp).bind(7777, ListenSocketAddr::UNSPECIFIED).unwrap();
    (stack, outer_iface, wg_iface, outer_udp, inner_udp, rx, tx)
}

fn pump(
    stack: &mut Stack<'_>,
    queues: &WgQueues<4>,
    outer_udp: UdpHandle,
    now: xarxa::time::Instant,
    wg_now: Instant,
    tai64n: Tai64n,
) {
    for _ in 0..16 {
        queues.set_time(wg_now, tai64n);
        stack.poll(now);
        let mut progress = false;
        while let Ok(pkt) = stack.udp_socket(outer_udp).recv() {
            let src = SocketAddr::from(pkt.meta.remote_addr);
            if queues.push_ingress(pkt.buf.into_driver_buf(), src).is_ok() {
                progress = true;
            }
        }
        while let Some(egress) = queues.take_egress() {
            let dst = xarxa::wire::SocketAddr::from(egress.dst);
            if stack.udp_socket(outer_udp).send_driver_buf(egress.buf, dst).is_ok() {
                progress = true;
            }
        }
        if !progress {
            break;
        }
    }
}

fn build_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut buf = vec![0u8; total_len];
    {
        let mut ip = xarxa::wire::Ipv4Packet::new_unchecked(&mut buf[..20]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(total_len as u16);
        ip.set_hop_limit(64);
        ip.set_next_header(xarxa::wire::IpProtocol::Udp);
        ip.set_src_addr(src);
        ip.set_dst_addr(dst);
        ip.fill_checksum();
    }
    {
        let mut udp = xarxa::wire::UdpPacket::new_unchecked(&mut buf[20..]);
        udp.set_src_port(src_port);
        udp.set_dst_port(dst_port);
        udp.set_len((8 + payload.len()) as u16);
        udp.payload_mut().copy_from_slice(payload);
        udp.fill_checksum(&IpAddr::V4(src), &IpAddr::V4(dst));
    }
    buf
}

fn udp_payload(frame: &mut [u8]) -> Vec<u8> {
    let mut ip = xarxa::wire::Ipv4Packet::new_checked(frame).unwrap();
    let udp = xarxa::wire::UdpPacket::new_checked(ip.payload_mut()).unwrap();
    udp.payload().to_vec()
}

fn outer_udp_dst(frame: &mut [u8]) -> Ipv4Addr {
    let ip = xarxa::wire::Ipv4Packet::new_checked(frame).unwrap();
    ip.dst_addr()
}

#[test]
fn transport_egress_encrypts_in_place() {
    let (mut tun_a, mut tun_b) = make_tunnels();
    let mut rng_a = TestRng(0);
    let mut rng_b = TestRng(0);
    let wg_now = Instant::from_millis(1000);
    complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, wg_now);

    let peer_outer = SocketAddr::from(([192, 0, 2, 2], 51820));
    let mut endpoints = [Some(peer_outer)];
    let queues = WgQueues::<4>::new();
    let driver = WgDriver::new(tun_a, ManagedSlice::Borrowed(&mut endpoints), TestRng(0), &queues);
    let pool = Box::leak(Box::new(StaticPool::<1536, 32>::new()));
    let (mut stack, _outer_iface, _wg_iface, outer_udp, inner_udp, _rx, tx) =
        setup_stack(driver, pool);

    queues.set_time(wg_now, Tai64n::from_unix(1, 0));
    stack.udp_socket(inner_udp).send_slice(b"hello", (IpAddr::v4(10, 0, 0, 2), 4321)).unwrap();

    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(1, 0),
    );

    let frames = tx.borrow();
    assert_eq!(frames.len(), 1);
    let mut frame = frames[0].clone();
    let mut wire = udp_payload(&mut frame);
    let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
    let DecapResult::InnerPacket { offset, len, .. } =
        tun_b.decapsulate_in_place(&mut wire, b"a", wg_now, &mut rng_b, &mut reply).unwrap()
    else {
        panic!("expected inner packet");
    };
    let mut inner = wire[offset..offset + len].to_vec();
    let mut ip = xarxa::wire::Ipv4Packet::new_checked(&mut inner).unwrap();
    assert_eq!(ip.next_header(), xarxa::wire::IpProtocol::Udp);
    let udp = xarxa::wire::UdpPacket::new_checked(ip.payload_mut()).unwrap();
    assert_eq!(udp.src_port(), 7777);
    assert_eq!(udp.dst_port(), 4321);
    assert_eq!(udp.payload(), b"hello");
}

#[test]
fn transport_ingress_decrypts_in_place() {
    let (mut tun_a, mut tun_b) = make_tunnels();
    let mut rng_a = TestRng(0);
    let mut rng_b = TestRng(0);
    let wg_now = Instant::from_millis(1000);
    complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, wg_now);

    let peer_outer = SocketAddr::from(([192, 0, 2, 2], 51820));
    let mut endpoints = [Some(peer_outer)];
    let queues = WgQueues::<4>::new();
    let driver = WgDriver::new(tun_a, ManagedSlice::Borrowed(&mut endpoints), TestRng(0), &queues);
    let pool = Box::leak(Box::new(StaticPool::<1536, 32>::new()));
    let (mut stack, _outer_iface, _wg_iface, outer_udp, inner_udp, rx, _tx) =
        setup_stack(driver, pool);

    let inner = build_udp_packet(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(10, 0, 0, 1),
        4321,
        7777,
        b"world",
    );
    let mut wire = vec![0u8; 256];
    let EncapResult::SendPacket { len, .. } = tun_b.encapsulate(&inner, &mut wire, wg_now).unwrap()
    else {
        panic!("expected encrypted packet");
    };
    wire.truncate(len);
    let outer = build_udp_packet(
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        51820,
        51820,
        &wire,
    );
    rx.borrow_mut().push_back(outer);

    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(1, 0),
    );

    let pkt = stack.udp_socket(inner_udp).recv().unwrap();
    assert_eq!(
        pkt.meta.remote_addr,
        xarxa::wire::SocketAddr::from((IpAddr::v4(10, 0, 0, 2), 4321))
    );
    assert_eq!(&pkt.buf[..], b"world");
}

#[test]
fn handshake_through_driver() {
    let (tun_a, mut tun_b) = make_tunnels();
    let mut rng_b = TestRng(0);
    let wg_now = Instant::from_millis(1000);
    let peer_outer = SocketAddr::from(([192, 0, 2, 2], 51820));
    let mut endpoints = [Some(peer_outer)];
    let queues = WgQueues::<4>::new();
    let driver = WgDriver::new(tun_a, ManagedSlice::Borrowed(&mut endpoints), TestRng(0), &queues);
    let pool = Box::leak(Box::new(StaticPool::<1536, 32>::new()));
    let (mut stack, _outer_iface, _wg_iface, outer_udp, inner_udp, rx, tx) =
        setup_stack(driver, pool);

    queues.set_time(wg_now, Tai64n::from_unix(1, 0));
    stack.udp_socket(inner_udp).send_slice(b"hello", (IpAddr::v4(10, 0, 0, 2), 4321)).unwrap();
    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(1, 0),
    );

    let mut frame = tx.borrow_mut().pop().unwrap();
    let mut init = udp_payload(&mut frame);
    assert_eq!(init.len(), HANDSHAKE_INIT_SIZE);
    let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
    let DecapResult::SendReply { len, .. } =
        tun_b.decapsulate_in_place(&mut init, b"a", wg_now, &mut rng_b, &mut reply).unwrap()
    else {
        panic!("expected handshake response");
    };
    let response = build_udp_packet(
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        51820,
        51820,
        &reply[..len],
    );
    rx.borrow_mut().push_back(response);
    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(2, 0),
    );

    let mut frame = tx.borrow_mut().pop().unwrap();
    let mut keepalive = udp_payload(&mut frame);
    assert_eq!(keepalive.len(), TRANSPORT_OVERHEAD);
    let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
    let DecapResult::Keepalive { peer_idx } =
        tun_b.decapsulate_in_place(&mut keepalive, b"a", wg_now, &mut rng_b, &mut unused).unwrap()
    else {
        panic!("expected keepalive");
    };
    assert_eq!(peer_idx, 0);

    queues.set_time(wg_now, Tai64n::from_unix(3, 0));
    stack.udp_socket(inner_udp).send_slice(b"hello", (IpAddr::v4(10, 0, 0, 2), 4321)).unwrap();
    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(3, 0),
    );

    let mut frame = tx.borrow_mut().pop().unwrap();
    let mut wire = udp_payload(&mut frame);
    let DecapResult::InnerPacket { offset, len, .. } =
        tun_b.decapsulate_in_place(&mut wire, b"a", wg_now, &mut rng_b, &mut unused).unwrap()
    else {
        panic!("expected inner packet");
    };
    let mut inner = wire[offset..offset + len].to_vec();
    let mut ip = xarxa::wire::Ipv4Packet::new_checked(&mut inner).unwrap();
    let udp = xarxa::wire::UdpPacket::new_checked(ip.payload_mut()).unwrap();
    assert_eq!(udp.payload(), b"hello");
}

#[test]
fn endpoint_roams_after_authenticated_ingress() {
    let (mut tun_a, mut tun_b) = make_tunnels();
    let mut rng_a = TestRng(0);
    let mut rng_b = TestRng(0);
    let wg_now = Instant::from_millis(1000);
    complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, wg_now);

    let peer_outer = SocketAddr::from(([192, 0, 2, 2], 51820));
    let mut endpoints = [Some(peer_outer)];
    let queues = WgQueues::<4>::new();
    let driver = WgDriver::new(tun_a, ManagedSlice::Borrowed(&mut endpoints), TestRng(0), &queues);
    let pool = Box::leak(Box::new(StaticPool::<1536, 32>::new()));
    let (mut stack, _outer_iface, _wg_iface, outer_udp, inner_udp, rx, tx) =
        setup_stack(driver, pool);

    let inner = build_udp_packet(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(10, 0, 0, 1),
        4321,
        7777,
        b"roam",
    );
    let mut wire = vec![0u8; 256];
    let EncapResult::SendPacket { len, .. } = tun_b.encapsulate(&inner, &mut wire, wg_now).unwrap()
    else {
        panic!("expected encrypted packet");
    };
    wire.truncate(len);
    let outer = build_udp_packet(
        Ipv4Addr::new(192, 0, 2, 3),
        Ipv4Addr::new(192, 0, 2, 1),
        51820,
        51820,
        &wire,
    );
    rx.borrow_mut().push_back(outer);
    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(1, 0),
    );
    let pkt = stack.udp_socket(inner_udp).recv().unwrap();
    assert_eq!(&pkt.buf[..], b"roam");

    queues.set_time(wg_now, Tai64n::from_unix(2, 0));
    stack.udp_socket(inner_udp).send_slice(b"back", (IpAddr::v4(10, 0, 0, 2), 4321)).unwrap();
    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(2, 0),
    );
    let mut frame = tx.borrow_mut().pop().unwrap();
    assert_eq!(outer_udp_dst(&mut frame), Ipv4Addr::new(192, 0, 2, 3));
}

#[test]
fn endpoint_command_configures_peer() {
    let (mut tun_a, mut tun_b) = make_tunnels();
    let mut rng_a = TestRng(0);
    let mut rng_b = TestRng(0);
    let wg_now = Instant::from_millis(1000);
    complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, wg_now);

    let mut endpoints = [None];
    let queues = WgQueues::<4>::new();
    let driver = WgDriver::new(tun_a, ManagedSlice::Borrowed(&mut endpoints), TestRng(0), &queues);
    let pool = Box::leak(Box::new(StaticPool::<1536, 32>::new()));
    let (mut stack, _outer_iface, _wg_iface, outer_udp, inner_udp, _rx, tx) =
        setup_stack(driver, pool);

    let peer_outer = SocketAddr::from(([192, 0, 2, 2], 51820));
    assert!(queues.set_endpoint(0, Some(peer_outer)));
    queues.set_time(wg_now, Tai64n::from_unix(1, 0));
    stack.udp_socket(inner_udp).send_slice(b"hello", (IpAddr::v4(10, 0, 0, 2), 4321)).unwrap();
    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(1, 0),
    );
    assert_eq!(tx.borrow().len(), 1);
}

#[test]
fn under_load_command_returns_cookie_reply() {
    let (tun_a, mut tun_b) = make_tunnels();
    let mut rng_b = TestRng(0);
    let wg_now = Instant::from_millis(1000);
    let peer_outer = SocketAddr::from(([192, 0, 2, 2], 51820));
    let mut endpoints = [Some(peer_outer)];
    let queues = WgQueues::<4>::new();
    let driver = WgDriver::new(tun_a, ManagedSlice::Borrowed(&mut endpoints), TestRng(0), &queues);
    let pool = Box::leak(Box::new(StaticPool::<1536, 32>::new()));
    let (mut stack, _outer_iface, _wg_iface, outer_udp, _inner_udp, rx, tx) =
        setup_stack(driver, pool);

    assert!(queues.set_under_load(true));
    let mut init = [0u8; HANDSHAKE_INIT_SIZE];
    tun_b.initiate_handshake(0, wg_now, Tai64n::from_unix(1, 0), &mut rng_b, &mut init).unwrap();
    let outer = build_udp_packet(
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        51820,
        51820,
        &init,
    );
    rx.borrow_mut().push_back(outer);
    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(1, 0),
    );

    let mut frame = tx.borrow_mut().pop().unwrap();
    let reply = udp_payload(&mut frame);
    assert_eq!(reply.len(), COOKIE_REPLY_SIZE);
    assert_eq!(reply[0], MSG_COOKIE_REPLY);
}

#[test]
fn malformed_ingress_is_dropped() {
    let (mut tun_a, mut tun_b) = make_tunnels();
    let mut rng_a = TestRng(0);
    let mut rng_b = TestRng(0);
    let wg_now = Instant::from_millis(1000);
    complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, wg_now);

    let peer_outer = SocketAddr::from(([192, 0, 2, 2], 51820));
    let mut endpoints = [Some(peer_outer)];
    let queues = WgQueues::<4>::new();
    let driver = WgDriver::new(tun_a, ManagedSlice::Borrowed(&mut endpoints), TestRng(0), &queues);
    let pool = Box::leak(Box::new(StaticPool::<1536, 32>::new()));
    let (mut stack, _outer_iface, _wg_iface, outer_udp, inner_udp, rx, tx) =
        setup_stack(driver, pool);

    let outer = build_udp_packet(
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        51820,
        51820,
        &[0u8; 10],
    );
    rx.borrow_mut().push_back(outer);
    pump(
        &mut stack,
        &queues,
        outer_udp,
        xarxa::time::Instant::from_millis(1000),
        wg_now,
        Tai64n::from_unix(1, 0),
    );
    assert!(stack.udp_socket(inner_udp).recv().is_err());
    assert!(tx.borrow().is_empty());
}

#[test]
fn transmit_drops_malformed_inner_packet() {
    let (tun_a, _tun_b) = make_tunnels();
    let queues = WgQueues::<4>::new();
    let mut endpoints = [Some(SocketAddr::from(([192, 0, 2, 2], 51820)))];
    let mut driver =
        WgDriver::new(tun_a, ManagedSlice::Borrowed(&mut endpoints), TestRng(0), &queues);
    queues.set_time(Instant::from_millis(1000), Tai64n::from_unix(1, 0));
    static POOL: StaticPool<1536, 4> = StaticPool::new();
    let mut buf = Pool::alloc(&POOL).unwrap();
    buf.reserve(80);
    buf.set_len(20);
    buf.fill(0xff);
    assert!(driver.transmit(buf).is_ok());
    assert!(queues.take_egress().is_none());
}

#[test]
fn egress_queue_applies_backpressure() {
    let (mut tun_a, mut tun_b) = make_tunnels();
    let mut rng_a = TestRng(0);
    let mut rng_b = TestRng(0);
    let wg_now = Instant::from_millis(1000);
    complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, wg_now);

    let queues = WgQueues::<4>::new();
    queues.set_time(wg_now, Tai64n::from_unix(1, 0));
    let mut endpoints = [Some(SocketAddr::from(([192, 0, 2, 2], 51820)))];
    let mut driver =
        WgDriver::new(tun_a, ManagedSlice::Borrowed(&mut endpoints), TestRng(0), &queues);
    static POOL: StaticPool<1536, 8> = StaticPool::new();
    let inner =
        build_udp_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2), 7777, 4321, b"x");
    for _ in 0..4 {
        let mut buf = Pool::alloc(&POOL).unwrap();
        buf.reserve(80);
        buf.set_len(inner.len());
        buf.copy_from_slice(&inner);
        assert!(driver.transmit(buf).is_ok());
    }
    assert!(!driver.can_transmit());
    assert!(queues.take_egress().is_some());
    assert!(driver.can_transmit());
}
