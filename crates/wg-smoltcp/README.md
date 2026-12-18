# wg-smoltcp

`no_std` [`smoltcp`](https://crates.io/crates/smoltcp) `Device` adapter for
[`wg-proto`](https://crates.io/crates/wg-proto).

`WgDevice` presents a WireGuard tunnel to `smoltcp` as a Layer-3 (`Medium::Ip`)
device, so `smoltcp` sockets route through the tunnel while your outer UDP socket
carries the ciphertext. Fixed-size staging buffers mean no allocator is
required.

## Usage

```rust
use wg_proto::{ManagedSlice, Peer, SecretKey, SoftwareCrypto, Tunnel};
use wg_smoltcp::WgDevice;

// Static private key, normally loaded from secure storage.
let private = SecretKey::from_bytes([0u8; 32]);
let peers: ManagedSlice<'_, Peer<'_>> = ManagedSlice::Borrowed(&mut []);
let tunnel = Tunnel::new(SoftwareCrypto, private, peers);

// Defaults: MTU 1420, 1488-byte staging buffers, 128-word (8192-bit) replay windows.
let mut device: WgDevice<'_, SoftwareCrypto> = WgDevice::new(tunnel);
```

Register the device with an `smoltcp::iface::Interface` as interface 1, with the
physical NIC as interface 0 (for the outer UDP route). Then:

- **Outbound:** `smoltcp` calls `Device::transmit`; the encrypted packet is
  retrieved with `WgDevice::take_tx` and sent over the outer UDP socket.
  `take_handshake_needed` reports peers whose session must be initiated first,
  and `take_tx_error` reports packets that could not be staged (for example, no
  route); both are small queues, so drain them until `None`. Drain `take_tx`
  after every poll: while a packet is staged, ingress is refused so a reply
  cannot overwrite it.
- **Inbound:** receive UDP into `WgDevice::rx_buf_mut` and call `ingest_rx_buf`
  (or `ingest_udp` with a slice). `IngestResult::PacketReady` makes the decrypted
  packet available to `smoltcp`; `IngestResult::SendReply` means send
  `reply_buf[..len]` back to the sender. Ingesting while a packet is still staged
  returns `TunnelError::RxBufferFull` instead of overwriting it.
- **Timers:** `poll_timers` emits handshake initiations and keepalives; schedule
  it at `next_deadline` and call it until `None` to drain all due peers.

`DEFAULT_MTU` (1420) and `wire_buf_size(mtu)` help size buffers for a given inner
MTU; `to_smoltcp_instant` / `from_smoltcp_instant` convert between the two clock
types.

## Features

- `software-crypto` (default): forwards to the `wg-proto` pure-Rust backend.
- `proto-ipv4` (default) / `proto-ipv6`: inner IP versions enabled in `smoltcp`.
- `alloc` / `std`: allocate owned peer storage and enable `smoltcp`'s `std`
  features.

Rust 1.91 or newer (the `smoltcp` MSRV). Licensed under MIT or Apache-2.0.
