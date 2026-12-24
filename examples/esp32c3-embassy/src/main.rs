//! ESP32-C3 WireGuard over Wi-Fi example using Embassy + smoltcp.

#![no_std]
#![no_main]

use core::future::Future;
use core::net::{Ipv4Addr, SocketAddrV4};
use core::task::{Context, Poll, Waker};
use embassy_executor::Spawner;
use embassy_net::{
    Config as NetConfig, IpEndpoint, StackResources,
    udp::{PacketMetadata as NetMeta, UdpSocket},
};
use embassy_time::{Duration as EmbassyDuration, Instant as EmbassyInstant, Timer};
use esp_alloc as _;
use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    interrupt::software::SoftwareInterruptControl,
    ram,
    rng::Rng,
    timer::timg::TimerGroup,
};
use esp_println as _;
use esp_radio::wifi::{
    Config as WifiConfig, ControllerConfig, Interface as WifiInterface, WifiController,
    sta::StationConfig,
};
use log::{debug, info, warn};
use smoltcp::{
    iface::{Config as SmolConfig, Interface, SocketSet, SocketStorage},
    socket::{
        tcp::{self as smol_tcp, SocketBuffer as TcpBuffer},
        udp::{self as smol_udp, PacketBuffer, PacketMetadata},
    },
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address},
};
use static_cell::StaticCell;
use wg_proto::{
    AllowedIp, HANDSHAKE_INIT_SIZE, HANDSHAKE_RESP_SIZE, Instant as WgInstant, ManagedSlice, Peer,
    PeerConfig, PublicKey, Random, RandomError, SecretKey, SoftwareCrypto, Tai64n, Tunnel,
};
use wg_smoltcp::{IngestResult, WgDevice, to_smoltcp_instant};

#[cfg(feature = "bench")]
mod bench;

esp_bootloader_esp_idf::esp_app_desc!();

/// ESP32-C3 hardware RNG-backed randomness source.
struct HardwareRng(Rng);

impl Random for HardwareRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.0.read(dest);
        Ok(())
    }
}

const MAX_DATAGRAMS_PER_POLL: usize = 8;

fn tcp_state_name(state: smol_tcp::State) -> &'static str {
    match state {
        smol_tcp::State::Closed => "closed",
        smol_tcp::State::Listen => "listen",
        smol_tcp::State::SynReceived => "syn-received",
        smol_tcp::State::SynSent => "syn-sent",
        smol_tcp::State::Established => "established",
        smol_tcp::State::FinWait1 => "fin-wait-1",
        smol_tcp::State::FinWait2 => "fin-wait-2",
        smol_tcp::State::CloseWait => "close-wait",
        smol_tcp::State::Closing => "closing",
        smol_tcp::State::LastAck => "last-ack",
        smol_tcp::State::TimeWait => "time-wait",
    }
}

/// Runs `fut` and warns if it blocks the loop for long enough to matter.
async fn timed<T>(label: &str, fut: impl Future<Output = T>) -> T {
    let started = EmbassyInstant::now();
    let out = fut.await;
    let us = started.elapsed().as_micros();
    if us > 20_000 {
        warn!("{} blocked for {} us", label, us);
    }
    out
}

/// Non-blocking receive; `embassy-net` exposes no `try_recv_from`.
fn try_recv_from(
    socket: &UdpSocket<'_>,
    buf: &mut [u8],
) -> Option<(usize, embassy_net::udp::UdpMetadata)> {
    let mut cx = Context::from_waker(Waker::noop());
    match socket.poll_recv_from(buf, &mut cx) {
        Poll::Ready(Ok(datagram)) => Some(datagram),
        _ => None,
    }
}

fn now_wg() -> WgInstant {
    WgInstant::from_millis(EmbassyInstant::now().as_millis())
}

fn now_tai64n() -> Tai64n {
    let us = EmbassyInstant::now().as_micros();
    // Base offset > 2024 Unix epoch + monotonic uptime; persist boot counter in flash for production.
    Tai64n::from_unix(
        1_700_000_000 + (us / 1_000_000),
        ((us % 1_000_000) * 1_000) as u32,
    )
}

const fn parse_key_32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    if b.len() == 64 {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            out[i] = (hex_nibble(b[2 * i]) << 4) | hex_nibble(b[2 * i + 1]);
            i += 1;
        }
        out
    } else if b.len() == 44 && b[43] == b'=' {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 10 {
            let off = i * 4;
            let v0 = b64_val(b[off]);
            let v1 = b64_val(b[off + 1]);
            let v2 = b64_val(b[off + 2]);
            let v3 = b64_val(b[off + 3]);
            out[i * 3] = (v0 << 2) | (v1 >> 4);
            out[i * 3 + 1] = ((v1 & 0x0f) << 4) | (v2 >> 2);
            out[i * 3 + 2] = ((v2 & 0x03) << 6) | v3;
            i += 1;
        }
        let v0 = b64_val(b[40]);
        let v1 = b64_val(b[41]);
        let v2 = b64_val(b[42]);
        out[30] = (v0 << 2) | (v1 >> 4);
        out[31] = ((v1 & 0x0f) << 4) | (v2 >> 2);
        out
    } else {
        panic!("key must be 44 base64 chars or 64 hex chars");
    }
}

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hex character"),
    }
}

const fn b64_val(c: u8) -> u8 {
    match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("invalid base64 character"),
    }
}

fn parse_ipv4_port(s: &str) -> Option<SocketAddrV4> {
    let mut parts = s.split(':');
    let ip_str = parts.next()?;
    let port_str = parts.next()?;
    let port: u16 = port_str.parse().ok()?;
    let mut octets = [0u8; 4];
    let mut i = 0;
    for part in ip_str.split('.') {
        if i >= 4 {
            return None;
        }
        octets[i] = part.parse().ok()?;
        i += 1;
    }
    if i != 4 {
        return None;
    }
    Some(SocketAddrV4::new(Ipv4Addr::from(octets), port))
}

#[embassy_executor::task]
async fn wifi_connection(mut controller: WifiController<'static>) {
    loop {
        info!("Connecting to Wi-Fi...");
        match controller.connect_async().await {
            Ok(info) => {
                info!("Wi-Fi connected: {:?}", info);
                let info = controller.wait_for_disconnect_async().await.ok();
                warn!("Wi-Fi disconnected: {:?}", info);
            }
            Err(e) => {
                warn!("Failed to connect to Wi-Fi: {:?}", e);
            }
        }
        Timer::after(EmbassyDuration::from_secs(2)).await;
    }
}

#[embassy_executor::task]
async fn net_task(mut runner: embassy_net::Runner<'static, WifiInterface<'static>>) -> ! {
    runner.run().await
}

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    esp_println::logger::init_logger_from_env();
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);
    info!("esp32c3-embassy WireGuard + smoltcp starting");

    esp_alloc::heap_allocator!(#[ram(reclaimed)] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: 36 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let sw_int = SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_int.software_interrupt0);

    let mut rng = HardwareRng(Rng::new());

    #[cfg(feature = "bench")]
    bench::run(&mut rng);

    let Some(ssid) = option_env!("WIFI_SSID") else {
        warn!("WIFI_SSID not set at build time; hardware init + wg-smoltcp ready.");
        loop {
            Timer::after(EmbassyDuration::from_secs(1)).await;
        }
    };
    let password = option_env!("WIFI_PASSWORD").unwrap_or("");
    let station_config = WifiConfig::Station(
        StationConfig::default()
            .with_ssid(ssid)
            .with_password(password.into()),
    );

    info!("Starting Wi-Fi for SSID: {}", ssid);
    let (controller, interfaces) = esp_radio::wifi::new(
        peripherals.WIFI,
        ControllerConfig::default().with_initial_config(station_config),
    )
    .expect("Wi-Fi init failed");
    let wifi_interface = interfaces.station;

    let rng_seed = Rng::new();
    let seed = (rng_seed.random() as u64) << 32 | rng_seed.random() as u64;

    static RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
    let (stack, runner) = embassy_net::new(
        wifi_interface,
        NetConfig::dhcpv4(Default::default()),
        RESOURCES.init(StackResources::new()),
        seed,
    );
    spawner.spawn(wifi_connection(controller).unwrap());
    spawner.spawn(net_task(runner).unwrap());

    // Configure WireGuard peer & inner smoltcp stack (static storage, zero heap allocation).
    const LOCAL_PRIV: [u8; 32] = parse_key_32(match option_env!("WG_PRIVATE_KEY") {
        Some(k) => k,
        None => "2222222222222222222222222222222222222222222222222222222222222222",
    });
    const PEER_PUB: [u8; 32] = parse_key_32(match option_env!("WG_PEER_PUBLIC_KEY") {
        Some(k) => k,
        None => "e31a6b73e9e4c5a3736b15d03b0f5674f4c8459e909446e042006947c7b7e53f",
    });
    let local_priv = SecretKey::from(LOCAL_PRIV);
    let peer_pub = PublicKey(PEER_PUB);

    let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
    let mut crypto = SoftwareCrypto;
    let peer = Peer::new(
        &mut crypto,
        &local_priv,
        PeerConfig {
            public_key: peer_pub,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(&mut allowed),
            persistent_keepalive: Some(wg_proto::Duration::from_secs(25)),
        },
    )
    .expect("valid WireGuard peer key");

    let mut peers = [peer];
    let tunnel = Tunnel::new(
        SoftwareCrypto,
        local_priv,
        ManagedSlice::Borrowed(&mut peers),
    );
    // 4-word (256-bit) replay filter keeps per-session RAM tiny on MCU.
    let mut wg_dev: WgDevice<'_, SoftwareCrypto, 1420, 1488, 4> = WgDevice::new(tunnel);

    let mut iface = Interface::new(
        SmolConfig::new(HardwareAddress::Ip),
        &mut wg_dev,
        to_smoltcp_instant(now_wg()),
    );
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(10, 0, 1, 2)),
                24,
            ))
            .unwrap();
    });

    let mut rx_meta = [PacketMetadata::EMPTY; 2];
    let mut rx_payload = [0u8; 512];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_payload = [0u8; 512];
    let mut inner_udp = smol_udp::Socket::new(
        PacketBuffer::new(&mut rx_meta[..], &mut rx_payload[..]),
        PacketBuffer::new(&mut tx_meta[..], &mut tx_payload[..]),
    );
    inner_udp.bind(7777).unwrap();

    let mut tcp_rx = [0u8; 512];
    let mut tcp_tx = [0u8; 512];
    let mut inner_tcp = smol_tcp::Socket::new(
        TcpBuffer::new(&mut tcp_rx[..]),
        TcpBuffer::new(&mut tcp_tx[..]),
    );
    inner_tcp.listen(80).unwrap();

    let mut sock_storage = [SocketStorage::EMPTY; 2];
    let mut sockets = SocketSet::new(&mut sock_storage[..]);
    let udp_handle = sockets.add(inner_udp);
    let tcp_handle = sockets.add(inner_tcp);

    info!("WireGuard + smoltcp inner stack initialized (10.0.1.2/24, HTTP :80, UDP echo :7777)");

    info!("Waiting for DHCP...");
    stack.wait_config_up().await;
    if let Some(cfg) = stack.config_v4() {
        info!("Wi-Fi IPv4: {}", cfg.address);
    }

    let mut peer_ep: Option<IpEndpoint> = option_env!("WG_ENDPOINT")
        .and_then(parse_ipv4_port)
        .map(|addr| IpEndpoint::new(embassy_net::IpAddress::Ipv4(*addr.ip()), addr.port()));

    let mut udp_rx_meta = [NetMeta::EMPTY; 4];
    let mut udp_rx_buf = [0u8; 2048];
    let mut udp_tx_meta = [NetMeta::EMPTY; 4];
    let mut udp_tx_buf = [0u8; 2048];
    let mut outer_udp = UdpSocket::new(
        stack,
        &mut udp_rx_meta,
        &mut udp_rx_buf,
        &mut udp_tx_meta,
        &mut udp_tx_buf,
    );
    outer_udp.bind(51821).unwrap();
    info!("WireGuard listening on outer UDP :51821");

    // Initiate handshake immediately if WG_ENDPOINT was configured; otherwise wait for peer.
    if let Some(ep) = peer_ep {
        let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
        if let Ok(len) = wg_dev.tunnel_mut().initiate_handshake(
            0,
            now_wg(),
            now_tai64n(),
            &mut rng,
            &mut init_buf,
        ) {
            let _ = outer_udp.send_to(&init_buf[..len], ep).await;
            info!("Sent WireGuard Handshake Initiation to {}", ep);
        }
    }

    let mut reply_buf = [0u8; HANDSHAKE_RESP_SIZE];
    let mut timer_buf = [0u8; HANDSHAKE_INIT_SIZE];
    let mut echo_scratch = [0u8; 512];
    let mut http_req_buf = [0u8; 256];
    let mut last_tcp_state = "closed";

    loop {
        let now = now_wg();

        // Drain every queued outer datagram. Handling one per loop pass lets the
        // Wi-Fi RX queue overflow on bursts, which costs a TCP retransmit timeout.
        for _ in 0..MAX_DATAGRAMS_PER_POLL {
            if wg_dev.has_rx_packet() || !outer_udp.may_recv() {
                break;
            }
            let Some((n, meta)) = try_recv_from(&outer_udp, wg_dev.rx_buf_mut()) else {
                break;
            };

            let mut addr_bytes = [0u8; 6];
            let embassy_net::IpAddress::Ipv4(v4) = meta.endpoint.addr;
            addr_bytes[..4].copy_from_slice(&v4.octets());
            addr_bytes[4..6].copy_from_slice(&meta.endpoint.port.to_be_bytes());

            if let Ok(hdr) = wg_proto::wire::TransportHeader::parse(&wg_dev.rx_buf_mut()[..n]) {
                debug!(
                    "wg rx idx={} ctr={}",
                    hdr.receiver_index.get(),
                    hdr.counter.get()
                );
            }
            let started = EmbassyInstant::now();
            let res = wg_dev.ingest_rx_buf(n, &addr_bytes, now, &mut rng, &mut reply_buf);
            debug!(
                "outer {}B decapsulated in {} us",
                n,
                started.elapsed().as_micros()
            );
            if let Ok(res) = res {
                match res {
                    IngestResult::SendReply { peer_idx, len } => {
                        if peer_idx.is_some() {
                            peer_ep = Some(meta.endpoint);
                        }
                        let _ = timed(
                            "wg reply tx",
                            outer_udp.send_to(&reply_buf[..len], meta.endpoint),
                        )
                        .await;
                    }
                    IngestResult::PacketReady { .. } | IngestResult::Keepalive { .. } => {
                        peer_ep = Some(meta.endpoint);
                    }
                    IngestResult::Done => {}
                }
            }
        }

        // Poll inner smoltcp stack (handles ICMP ping, UDP :7777, TCP :80).
        let poll_started = EmbassyInstant::now();
        iface.poll(to_smoltcp_instant(now), &mut wg_dev, &mut sockets);
        let poll_us = poll_started.elapsed().as_micros();
        if poll_us > 10_000 {
            warn!("smoltcp poll took {} us", poll_us);
        }

        if let Some((_peer_idx, pkt)) = wg_dev.take_tx()
            && let Some(ep) = peer_ep
        {
            if let Ok(hdr) = wg_proto::wire::TransportHeader::parse(pkt) {
                debug!(
                    "wg tx idx={} ctr={} len={}",
                    hdr.receiver_index.get(),
                    hdr.counter.get(),
                    pkt.len()
                );
            }
            let sent = timed("wg tx", outer_udp.send_to(pkt, ep)).await;
            if sent.is_err() {
                warn!("wg tx failed");
            }
        }

        // UDP echo server on 10.0.1.2:7777.
        {
            let sock = sockets.get_mut::<smol_udp::Socket>(udp_handle);
            if let Ok((data, meta)) = sock.recv() {
                let started = EmbassyInstant::now();
                let len = data.len().min(echo_scratch.len());
                echo_scratch[..len].copy_from_slice(&data[..len]);
                let queued = sock.send_slice(&echo_scratch[..len], meta.endpoint).is_ok();
                info!(
                    "UDP echo {} bytes from {} queued={} in {} us",
                    len,
                    meta.endpoint.port,
                    queued,
                    started.elapsed().as_micros()
                );
            }
        }

        // Minimal HTTP server on 10.0.1.2:80 for `curl http://10.0.1.2/`.
        {
            let sock = sockets.get_mut::<smol_tcp::Socket>(tcp_handle);
            let state = tcp_state_name(sock.state());
            if state != last_tcp_state {
                last_tcp_state = state;
                info!("TCP {} at {} us", state, EmbassyInstant::now().as_micros());
            }
            if sock.can_recv() {
                if let Ok(n) = sock.recv_slice(&mut http_req_buf)
                    && n > 0
                {
                    let started = EmbassyInstant::now();
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 31\r\nConnection: close\r\n\r\nhello from esp32-c3 wireguard!\n";
                    let queued = sock.send_slice(resp).is_ok();
                    sock.close();
                    info!(
                        "HTTP {}B request, response queued={} in {} us",
                        n,
                        queued,
                        started.elapsed().as_micros()
                    );
                }
            } else if matches!(
                sock.state(),
                smol_tcp::State::Closed | smol_tcp::State::TimeWait
            ) {
                let _ = sock.listen(80);
            }
        }

        // A packet was dropped for lack of a session: start a handshake now rather
        // than waiting for the timers to notice.
        if let Some(peer_idx) = wg_dev.take_handshake_needed()
            && let Some(ep) = peer_ep
            && let Ok(len) = wg_dev.tunnel_mut().initiate_handshake(
                peer_idx,
                now,
                now_tai64n(),
                &mut rng,
                &mut timer_buf,
            )
        {
            let _ = outer_udp.send_to(&timer_buf[..len], ep).await;
        }

        // Drive WireGuard timers. A rekey initiation costs ~30 ms of X25519, so it is
        // worth flagging if it ever lands in a latency-sensitive iteration.
        let timer_started = EmbassyInstant::now();
        let timer_event = wg_dev.poll_timers(now, now_tai64n(), &mut rng, &mut timer_buf);
        let timer_us = timer_started.elapsed().as_micros();
        if timer_us > 10_000 {
            warn!("wg timer action took {} us", timer_us);
        }
        if let Ok(Some((_peer_idx, len))) = timer_event
            && let Some(ep) = peer_ep
        {
            let _ = timed("wg timer tx", outer_udp.send_to(&timer_buf[..len], ep)).await;
        }

        // Bound the idle wait so smoltcp retransmit/ACK timers and WireGuard timers
        // still run with no traffic; incoming datagrams are picked up next tick.
        Timer::after(EmbassyDuration::from_millis(1)).await;
    }
}
