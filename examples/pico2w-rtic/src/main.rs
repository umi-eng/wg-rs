//! Raspberry Pi Pico 2 W (RP2350 + CYW43439) WireGuard over Wi-Fi example using RTIC + smoltcp.
//!
//! Same hardware and behaviour as `pico2w-embassy`, but RTIC owns the scheduler:
//! `cyw43`, `embassy-net`, and the WireGuard/smoltcp loop each run as an RTIC async
//! task on a software-interrupt dispatcher. `embassy-rp`/`embassy-time` are still
//! used as the HAL and time driver.

#![no_std]
#![no_main]

use core::future::Future;
use core::mem::MaybeUninit;
use core::net::{Ipv4Addr, SocketAddrV4};
use core::task::{Context, Poll, Waker};
use cyw43::JoinOptions;
use cyw43_pio::{PioSpi, RM2_CLOCK_DIVIDER};
use defmt::{info, warn};
use embassy_net::{
    Config as NetConfig, IpEndpoint, StackResources,
    udp::{PacketMetadata as NetMeta, UdpSocket},
};
use embassy_rp::{
    bind_interrupts,
    dma::{Channel as DmaChannel, InterruptHandler as DmaInterruptHandler},
    gpio::{Level, Output},
    peripherals::{DMA_CH0, PIO0, TRNG},
    pio::{InterruptHandler as PioInterruptHandler, Pio},
    trng::{Config as TrngConfig, InterruptHandler as TrngInterruptHandler, Trng},
};
use embassy_time::{Duration as EmbassyDuration, Instant as EmbassyInstant, Timer};
use smoltcp::{
    iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet, SocketStorage},
    socket::{
        tcp::{self as smol_tcp, SocketBuffer as TcpBuffer},
        udp::{self as smol_udp, PacketBuffer, PacketMetadata},
    },
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address},
};
use wg_proto::{
    AllowedIp, HANDSHAKE_INIT_SIZE, HANDSHAKE_RESP_SIZE, Instant as WgInstant, ManagedSlice, Peer,
    PeerConfig, PublicKey, Random, RandomError, SecretKey, SoftwareCrypto, Tai64n, Tunnel,
};
use wg_smoltcp::{IngestResult, WgDevice, to_smoltcp_instant};
#[cfg(feature = "bench")]
mod bench;

use {defmt_rtt as _, panic_probe as _};

#[unsafe(link_section = ".bi_entries")]
#[used]
pub static PICOTOOL_ENTRIES: [embassy_rp::binary_info::EntryAddr; 4] = [
    embassy_rp::binary_info::rp_program_name!(c"pico2w-rtic-wg-smoltcp"),
    embassy_rp::binary_info::rp_program_description!(c"WireGuard over Wi-Fi on Pico 2 W (RTIC)"),
    embassy_rp::binary_info::rp_cargo_version!(),
    embassy_rp::binary_info::rp_program_build_attribute!(),
];

bind_interrupts!(struct Irqs {
    PIO0_IRQ_0 => PioInterruptHandler<PIO0>;
    DMA_IRQ_0 => DmaInterruptHandler<DMA_CH0>;
    TRNG_IRQ => TrngInterruptHandler<TRNG>;
});

/// RP2350 TRNG-backed randomness source.
struct HardwareRng<'d>(Trng<'d, TRNG>);

impl Random for HardwareRng<'_> {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.0.blocking_fill_bytes(dest);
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

/// Runs `fut` and warns if it blocks the loop for long enough to matter. A slow
/// `send_to` means the CYW43 TX path stalled, not that crypto is slow.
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

#[allow(clippy::result_large_err)]
#[rtic::app(device = embassy_rp::pac, peripherals = false, dispatchers = [SWI_IRQ_0])]
mod app {
    use super::*;

    #[shared]
    struct Shared {}

    #[local]
    struct Local {
        state_ref: &'static mut cyw43::State,
        resources_ref: &'static mut StackResources<3>,
        wg_dev_ref: &'static mut MaybeUninit<WgDevice<'static, SoftwareCrypto, 1420, 1488, 4>>,
        iface_ref: &'static mut MaybeUninit<Interface>,
        sockets_ref: &'static mut MaybeUninit<SocketSet<'static>>,
        udp_handle_ref: &'static mut MaybeUninit<SocketHandle>,
        tcp_handle_ref: &'static mut MaybeUninit<SocketHandle>,
        outer_rx_meta_ref: &'static mut [NetMeta; 4],
        outer_rx_buf_ref: &'static mut [u8; 2048],
        outer_tx_meta_ref: &'static mut [NetMeta; 4],
        outer_tx_buf_ref: &'static mut [u8; 2048],
    }

    #[init(local = [
        state: MaybeUninit<cyw43::State> = MaybeUninit::uninit(),
        resources: StackResources<3> = StackResources::new(),
        allowed: [AllowedIp; 1] = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)],
        peers: MaybeUninit<[Peer<'static, 4>; 1]> = MaybeUninit::uninit(),
        wg_dev: MaybeUninit<WgDevice<'static, SoftwareCrypto, 1420, 1488, 4>> = MaybeUninit::uninit(),
        iface: MaybeUninit<Interface> = MaybeUninit::uninit(),
        rx_meta: MaybeUninit<[PacketMetadata; 2]> = MaybeUninit::uninit(),
        rx_payload: [u8; 512] = [0u8; 512],
        tx_meta: MaybeUninit<[PacketMetadata; 2]> = MaybeUninit::uninit(),
        tx_payload: [u8; 512] = [0u8; 512],
        tcp_rx: [u8; 512] = [0u8; 512],
        tcp_tx: [u8; 512] = [0u8; 512],
        sock_storage: MaybeUninit<[SocketStorage<'static>; 2]> = MaybeUninit::uninit(),
        sockets: MaybeUninit<SocketSet<'static>> = MaybeUninit::uninit(),
        udp_handle: MaybeUninit<SocketHandle> = MaybeUninit::uninit(),
        tcp_handle: MaybeUninit<SocketHandle> = MaybeUninit::uninit(),
        outer_rx_meta: MaybeUninit<[NetMeta; 4]> = MaybeUninit::uninit(),
        outer_rx_buf: [u8; 2048] = [0u8; 2048],
        outer_tx_meta: MaybeUninit<[NetMeta; 4]> = MaybeUninit::uninit(),
        outer_tx_buf: [u8; 2048] = [0u8; 2048],
    ])]
    fn init(ctx: init::Context) -> (Shared, Local) {
        let p = embassy_rp::init(Default::default());
        info!("pico2w-rtic WireGuard + smoltcp starting");

        let rng = HardwareRng(Trng::new(p.TRNG, Irqs, TrngConfig::default()));

        #[cfg(feature = "bench")]
        let mut rng = rng;
        #[cfg(feature = "bench")]
        bench::run(&mut rng);

        let pwr = Output::new(p.PIN_23, Level::Low);
        let cs = Output::new(p.PIN_25, Level::High);
        let mut pio = Pio::new(p.PIO0, Irqs);
        let dma_ch = DmaChannel::new(p.DMA_CH0, Irqs);
        let spi = PioSpi::new(
            &mut pio.common,
            pio.sm0,
            RM2_CLOCK_DIVIDER,
            pio.irq0,
            cs,
            p.PIN_24,
            p.PIN_29,
            dma_ch,
        );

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

        let state = ctx.local.state.write(cyw43::State::new());
        let allowed = ctx.local.allowed;
        let mut crypto = SoftwareCrypto;
        let peer = Peer::new(
            &mut crypto,
            &local_priv,
            PeerConfig {
                public_key: peer_pub,
                preshared_key: None,
                allowed_ips: ManagedSlice::Borrowed(&mut allowed[..]),
                persistent_keepalive: Some(wg_proto::Duration::from_secs(25)),
            },
        )
        .expect("valid WireGuard peer key");

        let peers = ctx.local.peers.write([peer]);
        let tunnel = Tunnel::new(
            SoftwareCrypto,
            local_priv,
            ManagedSlice::Borrowed(&mut peers[..]),
        );
        let wg_dev = ctx.local.wg_dev.write(WgDevice::new(tunnel));

        let iface = ctx.local.iface.write(Interface::new(
            SmolConfig::new(HardwareAddress::Ip),
            wg_dev,
            to_smoltcp_instant(now_wg()),
        ));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)),
                    24,
                ))
                .unwrap();
        });

        let rx_meta = ctx.local.rx_meta.write([PacketMetadata::EMPTY; 2]);
        let rx_payload = ctx.local.rx_payload;
        let tx_meta = ctx.local.tx_meta.write([PacketMetadata::EMPTY; 2]);
        let tx_payload = ctx.local.tx_payload;
        let mut inner_udp = smol_udp::Socket::new(
            PacketBuffer::new(&mut rx_meta[..], &mut rx_payload[..]),
            PacketBuffer::new(&mut tx_meta[..], &mut tx_payload[..]),
        );
        inner_udp.bind(7777).unwrap();

        let tcp_rx = ctx.local.tcp_rx;
        let tcp_tx = ctx.local.tcp_tx;
        let mut inner_tcp = smol_tcp::Socket::new(
            TcpBuffer::new(&mut tcp_rx[..]),
            TcpBuffer::new(&mut tcp_tx[..]),
        );
        inner_tcp.listen(80).unwrap();

        let sock_storage = ctx.local.sock_storage.write([SocketStorage::EMPTY; 2]);
        let sockets = ctx.local.sockets.write(SocketSet::new(&mut sock_storage[..]));
        let udp_handle = sockets.add(inner_udp);
        let tcp_handle = sockets.add(inner_tcp);
        ctx.local.udp_handle.write(udp_handle);
        ctx.local.tcp_handle.write(tcp_handle);

        info!(
            "WireGuard + smoltcp inner stack initialized (10.0.0.2/24, HTTP :80, UDP echo :7777)"
        );

        let outer_rx_meta = ctx.local.outer_rx_meta.write([NetMeta::EMPTY; 4]);
        let outer_tx_meta = ctx.local.outer_tx_meta.write([NetMeta::EMPTY; 4]);

        // `pio.common` is only borrowed while loading the PIO program; the
        // `PioSpi` keeps the state machine and IRQ handles alive.
        main_task::spawn(rng, pwr, spi).ok().unwrap();

        (Shared {}, Local {
            state_ref: state,
            resources_ref: ctx.local.resources,
            wg_dev_ref: ctx.local.wg_dev,
            iface_ref: ctx.local.iface,
            sockets_ref: ctx.local.sockets,
            udp_handle_ref: ctx.local.udp_handle,
            tcp_handle_ref: ctx.local.tcp_handle,
            outer_rx_meta_ref: outer_rx_meta,
            outer_rx_buf_ref: ctx.local.outer_rx_buf,
            outer_tx_meta_ref: outer_tx_meta,
            outer_tx_buf_ref: ctx.local.outer_tx_buf,
        })
    }

    #[task(local_task)]
    async fn cyw43_task(
        _: cyw43_task::Context,
        runner: cyw43::Runner<'static, cyw43::SpiBus<Output<'static>, PioSpi<'static, PIO0, 0>>>,
    ) -> ! {
        runner.run().await
    }

    #[task(local_task)]
    async fn net_task(
        _: net_task::Context,
        mut runner: embassy_net::Runner<'static, cyw43::NetDriver<'static>>,
    ) -> ! {
        runner.run().await
    }

    #[task(local = [
        state_ref,
        resources_ref,
        wg_dev_ref,
        iface_ref,
        sockets_ref,
        udp_handle_ref,
        tcp_handle_ref,
        outer_rx_meta_ref,
        outer_rx_buf_ref,
        outer_tx_meta_ref,
        outer_tx_buf_ref,
    ])]
    async fn main_task(
        ctx: main_task::Context,
        mut rng: HardwareRng<'static>,
        pwr: Output<'static>,
        spi: PioSpi<'static, PIO0, 0>,
    ) -> ! {
        // The `#[init(local = [...])]` resources are separate statics; `Local`
        // holds `&'static mut` references to them. Move those references out once.
        let state: &'static mut cyw43::State = unsafe { core::ptr::read(&*ctx.local.state_ref) };
        let resources: &'static mut StackResources<3> =
            unsafe { core::ptr::read(&*ctx.local.resources_ref) };
        let wg_dev: &'static mut MaybeUninit<WgDevice<'static, SoftwareCrypto, 1420, 1488, 4>> =
            unsafe { core::ptr::read(&*ctx.local.wg_dev_ref) };
        let iface: &'static mut MaybeUninit<Interface> =
            unsafe { core::ptr::read(&*ctx.local.iface_ref) };
        let sockets: &'static mut MaybeUninit<SocketSet<'static>> =
            unsafe { core::ptr::read(&*ctx.local.sockets_ref) };
        let udp_handle: &'static mut MaybeUninit<SocketHandle> =
            unsafe { core::ptr::read(&*ctx.local.udp_handle_ref) };
        let tcp_handle: &'static mut MaybeUninit<SocketHandle> =
            unsafe { core::ptr::read(&*ctx.local.tcp_handle_ref) };
        let outer_rx_meta: &'static mut [NetMeta; 4] =
            unsafe { core::ptr::read(&*ctx.local.outer_rx_meta_ref) };
        let outer_rx_buf: &'static mut [u8; 2048] =
            unsafe { core::ptr::read(&*ctx.local.outer_rx_buf_ref) };
        let outer_tx_meta: &'static mut [NetMeta; 4] =
            unsafe { core::ptr::read(&*ctx.local.outer_tx_meta_ref) };
        let outer_tx_buf: &'static mut [u8; 2048] =
            unsafe { core::ptr::read(&*ctx.local.outer_tx_buf_ref) };
        let wg_dev = unsafe { &mut *wg_dev.as_mut_ptr() };
        let iface = unsafe { &mut *iface.as_mut_ptr() };
        let sockets = unsafe { &mut *sockets.as_mut_ptr() };
        let udp_handle = unsafe { *udp_handle.as_ptr() };
        let tcp_handle = unsafe { *tcp_handle.as_ptr() };

        static FW: cyw43::Aligned<cyw43::A4, [u8; cyw43_firmware::CYW43_43439A0.len()]> =
            cyw43::Aligned(*cyw43_firmware::CYW43_43439A0);
        static NVRAM: cyw43::Aligned<cyw43::A4, [u8; include_bytes!("../nvram_rp2040.bin").len()]> =
            cyw43::Aligned(*include_bytes!("../nvram_rp2040.bin"));
        let clm = cyw43_firmware::CYW43_43439A0_CLM;

        let (net_device, mut control, runner) = cyw43::new(state, pwr, spi, &FW, &NVRAM).await;
        ctx.local_spawner.cyw43_task(runner).ok().unwrap();

        control.init(clm).await;
        control
            .set_power_management(cyw43::PowerManagementMode::None)
            .await;

        let mut seed_bytes = [0u8; 8];
        rng.fill_bytes(&mut seed_bytes);
        let seed = u64::from_le_bytes(seed_bytes);

        let (stack, runner) = embassy_net::new(
            net_device,
            NetConfig::dhcpv4(Default::default()),
            resources,
            seed,
        );
        ctx.local_spawner.net_task(runner).ok().unwrap();

        let Some(ssid) = option_env!("WIFI_SSID") else {
            info!("WIFI_SSID not set at build time; hardware init + wg-smoltcp ready.");
            loop {
                control.gpio_set(0, true).await;
                Timer::after(EmbassyDuration::from_millis(500)).await;
                control.gpio_set(0, false).await;
                Timer::after(EmbassyDuration::from_millis(500)).await;
            }
        };
        let password = option_env!("WIFI_PASSWORD").unwrap_or("");
        let auth_modes = [
            cyw43::JoinAuth::Wpa2,
            cyw43::JoinAuth::Wpa2Wpa3,
            cyw43::JoinAuth::Wpa3,
        ];
        let mut attempt = 0usize;
        loop {
            let mut opts = JoinOptions::new(password.as_bytes());
            opts.auth = auth_modes[attempt % auth_modes.len()];
            info!("Joining Wi-Fi SSID: {} (auth: {:?})", ssid, opts.auth);
            match control.join(ssid, opts).await {
                Ok(()) => break,
                Err(e) => {
                    warn!("Wi-Fi join failed: {:?}, retrying...", e);
                    attempt = attempt.wrapping_add(1);
                    Timer::after(EmbassyDuration::from_secs(2)).await;
                }
            }
        }

        info!("Waiting for DHCP...");
        stack.wait_config_up().await;
        if let Some(cfg) = stack.config_v4() {
            info!("Wi-Fi IPv4: {}", cfg.address);
        }

        let mut peer_ep: Option<IpEndpoint> = option_env!("WG_ENDPOINT")
            .and_then(parse_ipv4_port)
            .map(|addr| IpEndpoint::new(embassy_net::IpAddress::Ipv4(*addr.ip()), addr.port()));

        let mut outer_udp = UdpSocket::new(
            stack,
            &mut outer_rx_meta[..],
            &mut outer_rx_buf[..],
            &mut outer_tx_meta[..],
            &mut outer_tx_buf[..],
        );
        outer_udp.bind(51820).unwrap();
        info!("WireGuard listening on outer UDP :51820");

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
            // cyw43 RX queue overflow on bursts, which costs a TCP retransmit timeout.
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
                    defmt::debug!(
                        "wg rx idx={} ctr={}",
                        hdr.receiver_index.get(),
                        hdr.counter.get()
                    );
                }
                let started = EmbassyInstant::now();
                let res = wg_dev.ingest_rx_buf(n, &addr_bytes, now, &mut rng, &mut reply_buf);
                defmt::debug!(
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
            iface.poll(to_smoltcp_instant(now), wg_dev, sockets);
            let poll_us = poll_started.elapsed().as_micros();
            if poll_us > 10_000 {
                warn!("smoltcp poll took {} us", poll_us);
            }

            if let Some((_peer_idx, pkt)) = wg_dev.take_tx()
                && let Some(ep) = peer_ep
            {
                if let Ok(hdr) = wg_proto::wire::TransportHeader::parse(pkt) {
                    defmt::debug!(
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

            // UDP echo server on 10.0.0.2:7777.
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

            // Minimal HTTP server on 10.0.0.2:80 for `curl http://10.0.0.2/`.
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
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 31\r\nConnection: close\r\n\r\nhello from pico 2 w wireguard!\n";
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
}
