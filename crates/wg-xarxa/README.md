# wg-xarxa

`no_std` [`xarxa`](https://crates.io/crates/xarxa) `Driver` adapter for
[`wg-proto`](https://crates.io/crates/wg-proto).

`WgDriver` presents a WireGuard tunnel to `xarxa` as a Layer-3 (`Medium::Ip`)
interface. Inner IP packets are encrypted in place in the `DriverBuf` xarxa
hands to the driver, then queued for the application to send over an outer UDP
socket. Inbound outer datagrams are queued by the application, decrypted in
place, and returned to xarxa in the same buffer. No packet copies and no
allocator are required.

## Usage

```rust
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use wg_proto::{
    AllowedIp, ManagedSlice, Peer, PeerConfig, PublicKey, SecretKey, SoftwareCrypto, Tai64n,
    Tunnel,
};
use wg_xarxa::{SystemRandom, WgDriver, WgQueues};
use xarxa::wire::{IpAddr, IpCidr, ListenSocketAddr};
use xarxa::Stack;

// Build the tunnel as in wg-proto.
let mut crypto = SoftwareCrypto;
let local = SecretKey::from([0u8; 32]);
let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
let peer = Peer::new(
    &mut crypto,
    &local,
    PeerConfig {
        public_key: PublicKey([0u8; 32]),
        preshared_key: None,
        allowed_ips: ManagedSlice::Borrowed(&mut allowed),
        persistent_keepalive: None,
    },
)?;
let mut peers = [peer];
let tunnel = Tunnel::new(crypto, local, ManagedSlice::Borrowed(&mut peers));

// One endpoint per peer; the driver updates it on authenticated roaming.
let mut endpoints = [Some(SocketAddr::V4(SocketAddrV4::new(
    Ipv4Addr::new(203, 0, 113, 1),
    51820,
)))];
let queues = WgQueues::new();
let driver = WgDriver::new(
    tunnel,
    ManagedSlice::Borrowed(&mut endpoints),
    SystemRandom,
    &queues,
);

// `stack` already has the physical interface added.
let wg_iface = stack.add_iface(Box::new(driver))?;
stack
    .iface(wg_iface)
    .set_ip_addrs([IpCidr::new(IpAddr::v4(10, 0, 0, 2), 24)])?;

// Bind the outer UDP socket on the physical interface.
let udp = stack.add_udp_socket()?;
stack.udp_socket(udp).bind(51820, ListenSocketAddr::UNSPECIFIED)?;

let start = std::time::Instant::now();
loop {
    let now = xarxa::time::Instant::now();
    let wg_now = wg_proto::Instant::from_millis(start.elapsed().as_millis() as u64);
    let tai64n = {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Tai64n::from_unix(d.as_secs(), d.subsec_nanos())
    };
    // Set the time before any operation that may transmit.
    queues.set_time(wg_now, tai64n);

    let _ = stack.poll(now);

    // Inbound: decrypt outer datagrams and hand inner packets to the driver.
    while let Ok(pkt) = stack.udp_socket(udp).recv() {
        let src = SocketAddr::from(pkt.meta.remote_addr);
        let _ = queues.push_ingress(pkt.buf.into_driver_buf(), src);
    }

    // Outbound: send encrypted packets through the outer UDP socket.
    while let Some(egress) = queues.take_egress() {
        let dst = xarxa::wire::SocketAddr::from(egress.dst);
        let _ = stack.udp_socket(udp).send_driver_buf(egress.buf, dst);
    }

    // Poll again to process ingress and send egress.
    let deadline = stack.poll(now);

    // Sleep until the earliest stack or WireGuard deadline.
    let mut wait = deadline - now;
    if let Some(wg_deadline) = queues.next_deadline() {
        let millis = wg_deadline.as_millis().saturating_sub(wg_now.as_millis());
        let wg_wait = xarxa::time::Duration::from_millis(u32::try_from(millis).unwrap_or(u32::MAX));
        wait = wait.min(wg_wait);
    }
    // sleep(wait);
}
```

The example uses the `std` feature for `SystemRandom` and `std::time`.

`set_time` must be called before any operation that can make the driver
transmit: `Stack::poll`, and inner socket sends such as `UdpSocket::send_slice`.
`tai64n` must be fresh for each handshake initiation.

The driver holds one buffer for timer-generated handshakes and keepalives. It
asks xarxa for it through `rx_wanted`/`rx_give` and returns it to the pool when
the packet is sent or dropped.

## Buffer sizing

`xarxa`'s pool buffers must hold the inner packet, the WireGuard transport
header and tag, and the outer headers. Size the pool with:

```rust
use wg_xarxa::buf_size;

// 1420-byte inner MTU, 64 bytes of outer headroom: 1520-byte pool buffers.
let size = buf_size(1420, 64);
```

The default `WgDriver` MTU is 1420 and its `tx_headroom` is 80 (64 bytes of
outer headroom plus the 16-byte WireGuard header). If the outer interface needs
more headroom, call `WgDriver::with_tx_headroom` and increase the pool buffer
size accordingly. A pool buffer must also be at least `HANDSHAKE_INIT_SIZE`
(148) bytes.

## Features

- `software-crypto` (default): forwards to the `wg-proto` pure-Rust backend.
- `alloc` / `std`: owned `ManagedSlice` variants; `std` also provides
  `SystemRandom` and enables `wg-proto/std`.

Rust 1.92 or newer (the `xarxa` MSRV). Licensed under MIT or Apache-2.0.
