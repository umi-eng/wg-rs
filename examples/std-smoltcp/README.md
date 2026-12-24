# `std-smoltcp` Example

Runs `wg-smoltcp::WgDevice` with a `smoltcp` IPv4/UDP stack on top of a userspace `std::net::UdpSocket`. Works on macOS without root or `utun` configuration.

## Loopback Demo (Self-Contained)

Starts two `smoltcp` + WireGuard nodes (`10.0.0.1` echo server, `10.0.0.2` client) over `127.0.0.1`, completes a Noise_IKpsk2 handshake, and echoes UDP datagrams through the tunnel:

```sh
cargo run -p std-smoltcp
```

## Peer Mode (e.g. Testing Against Pico 2 W)

Start the echo server on your Mac (listens on outer UDP `0.0.0.0:51820`, serves inner UDP echo on `10.0.0.1:7777`):

```sh
cargo run -p std-smoltcp -- server 0.0.0.0:51820 <local_priv> <peer_pub>
```

Or connect as a client to another peer:

```sh
cargo run -p std-smoltcp -- client <peer_ip>:51820 <local_priv> <peer_pub>
```

Keys may be standard WireGuard base64 (as printed by `wg genkey`/`wg pubkey`) or
64-character hex.
