# Integration Concept: `smoltcp` and `xarxa`

`wg-proto` is a sans-I/O protocol engine: it owns no sockets, clocks, or packet pools. A network stack integration bridges two sides:

- **Outer transport (ciphertext):** a UDP socket carrying WireGuard datagrams (`HandshakeInitiation`, `HandshakeResponse`, `CookieReply`, `TransportData`).
- **Inner interface (plaintext):** a Layer-3 IP device (`Medium::Ip`) exchanging raw IPv4/IPv6 packets with the stack.

```mermaid
flowchart TD
    App["Application Sockets (TCP/UDP/ICMP)"]
    Inner["Inner IP Interface (Medium::Ip)"]
    WG["wg-proto::Tunnel"]
    OuterUdp["Outer UDP Socket (port 51820)"]
    Phy["Physical NIC (Ethernet / Wi-Fi / Cellular)"]

    App <--> Inner
    Inner <--> WG
    WG <--> OuterUdp
    OuterUdp <--> Phy
```

## Buffer Layout for Zero-Copy In-Place Crypto

A WireGuard transport packet adds 16 bytes before the inner IP packet (`TransportHeader`) and 16..31 bytes after it (0..15 bytes zero-padding + 16-byte Poly1305 tag):

```text
| Outer Eth/IP/UDP | WG Header (16 B) | Inner IP Packet | Pad (0..15 B) | Poly1305 Tag (16 B) |
                   ^---- wg-proto operates in place over this slice ----^
```

- **TX:** reserve `TRANSPORT_HEADER_SIZE` (16 B) of headroom before the inner IP packet and `AEAD_TAG_SIZE + 15` (31 B) of tailroom after it, then call `Tunnel::encapsulate_in_place`.
- **RX:** hand the UDP payload slice directly to `Tunnel::decapsulate_in_place`. For `DecapResult::InnerPacket { offset, len, .. }`, advance the buffer start by `offset` (16 B) and truncate to `len`.

## `xarxa` Integration (Preferred Multi-Interface Target)

`xarxa` natively supports multiple interfaces (`Medium::Ethernet` + `Medium::Ip`) sharing a single owned packet pool, which avoids the double-stack limitation of `smoltcp`:

1. Register the physical NIC as interface 0 (with the outer route) and a `WgDevice` (`Medium::Ip`) as interface 1 (with the VPN subnet / default tunnel route).
2. Bind a `xarxa` UDP socket to interface 0 for the WireGuard port.
3. **Egress:** `xarxa` routes an inner IP packet to `WgDevice`. Because `xarxa` passes owned packet handles from its pool, `WgDevice` reserves 16 B headroom (or places inner IP at offset `outer_hdr + 16`), calls `Tunnel::encapsulate_in_place`, and sends the same packet handle out via the outer UDP socket. If `EncapResult::NeedsHandshake` is returned, retain one pending packet handle per peer (wireguard-go style single-packet staging queue) and emit a `HandshakeInitiation`.
4. **Ingress:** drain datagrams from the outer UDP socket, call `Tunnel::decapsulate_in_place`:
   - `SendReply`: immediately transmit the control packet back to the sender endpoint on the outer UDP socket.
   - `InnerPacket`: adjust packet slice to `offset..offset + len` and push the owned packet handle into `WgDevice`'s RX queue for `xarxa` to dispatch to inner sockets.
   - Track peer endpoint roaming by updating the peer's `SocketAddr` only after authentication succeeds (`Some(peer_idx)`).
5. **Timers:** combine `Tunnel::next_deadline()` with `xarxa`'s `poll_delay()` to wake the task on the earliest deadline; call `Tunnel::poll_timers(now)` in a loop until `None`, dispatching `SendHandshakeInitiation` / `SendKeepalive` for each event.

## `smoltcp` Integration

Because `smoltcp::iface::Interface` is single-interface, a WireGuard tunnel requires two `Interface` instances (outer + inner):

- **Outer `Interface`:** owns the physical `Device` and a `udp::Socket` for WireGuard traffic.
- **Inner `Interface`:** owns a `WgDevice` implementing `smoltcp::phy::Device` with `Medium::Ip` and `max_transmission_unit = outer_mtu - 60` (IPv4) or `outer_mtu - 80` (IPv6).
- **Driver loop (`poll`):**
  1. Poll the outer interface and drain its UDP socket into `Tunnel::decapsulate_in_place`, queueing decrypted inner packets (or staging a single RX buffer) for `WgDevice::receive`.
  2. Poll the inner interface; `WgDevice::transmit` provides a `TxToken` backed by a staging buffer with 16 B headroom, calls `Tunnel::encapsulate_in_place`, and writes the result to the outer UDP socket. Drain `take_tx` after every poll; while a packet is staged, `WgDevice::receive` refuses ingress so a reply cannot overwrite it.
  3. Poll `Tunnel::poll_timers(now)` until `None` and re-poll the outer interface if control packets or keepalives were queued.
  4. Sleep until `min(outer.poll_delay, inner.poll_delay, tunnel.next_deadline)`.

## Hardware Crypto & Embedded Considerations

- Pass a custom `Crypto` implementation to `Tunnel::new` (with `default-features = false` on `wg-proto`) to offload ChaCha20-Poly1305, BLAKE2s, or X25519 to MCU peripherals. All `Crypto` methods take `&mut self` to match owned HAL peripheral drivers.
- `ReplayFilter<WORDS>` defaults to 128 words (1 KiB / 8192-bit ring, 8128-bit window), matching wireguard-go. Tight-RAM targets can reduce `WORDS` (e.g. `Tunnel<C, 4>` = 32 B per session).
- `Tunnel` and `Peer` accept `ManagedSlice::Borrowed` so peer tables and `AllowedIp` lists live in static arrays without an allocator.
- Devices without an RTC should persist a boot counter in flash/NVRAM and combine it with monotonic `Instant` when generating `Tai64n` timestamps so handshakes are not rejected as replays across reboots.
