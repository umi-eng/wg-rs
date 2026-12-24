# `std-xarxa` Example

Runs `wg-xarxa::WgDriver` inside an `xarxa` stack on top of a userspace
`std::net::UdpSocket`. The loopback and peer modes work on macOS without root or
`utun` configuration; the local WireGuard peer recipe below uses `wg-quick`
(and therefore `sudo`).

Compared with `std-smoltcp`, the example is much smaller:

- `xarxa` owns the inner IP/UDP stack; there is no separate outer stack.
- `WgDriver` initiates handshakes, answers them, and runs WireGuard timers
  automatically during `Stack::poll`.
- The application only pumps outer WireGuard datagrams between the `std` UDP
  socket and `WgQueues`, and echoes inner UDP datagrams zero-copy with
  `UdpSocket::send_buf`.
- `wg_xarxa::SystemRandom` replaces the hand-written `Random` implementation.

## Loopback Demo (Self-Contained)

Starts two `xarxa` + WireGuard nodes (`10.0.0.1` echo server, `10.0.0.2` client)
over `127.0.0.1`, completes a Noise_IKpsk2 handshake, and echoes UDP datagrams
through the tunnel:

```sh
cargo run -p std-xarxa
```

## Peer Mode (e.g. Testing Against Pico 2 W)

Start the echo server on your Mac (listens on outer UDP `0.0.0.0:51820`, serves
inner UDP echo on `10.0.0.1:7777`):

```sh
cargo run -p std-xarxa -- server 0.0.0.0:51820 <local_priv> <peer_pub>
```

Or connect as a client to another peer:

```sh
cargo run -p std-xarxa -- client <peer_ip>:51820 <local_priv> <peer_pub>
```

Keys may be standard WireGuard base64 (as printed by `wg genkey`/`wg pubkey`) or
64-character hex.

## Local WireGuard Peer (macOS)

Install the tools:

```sh
brew install wireguard-tools
```

Generate a keypair for the peer and one for the example client:

```sh
rm -f server.key server.pub client.key client.pub
umask 077
wg genkey > server.key
wg pubkey < server.key > server.pub
wg genkey > client.key
wg pubkey < client.key > client.pub
```

`rm -f` matters if the files already exist: `umask` only affects newly
created files, and `wg` warns when writing to an existing world-readable file.

Create `wg0.conf`:

```ini
[Interface]
PrivateKey = <contents of server.key>
Address = 10.0.0.1/24
ListenPort = 51820
MTU = 1420

[Peer]
PublicKey = <contents of client.pub>
AllowedIPs = 10.0.0.2/32
```

Make sure the config is private (`wg-quick` rejects world-readable configs):

```sh
chmod 600 wg0.conf
```

Start and stop the peer:

```sh
sudo wg-quick up ./wg0.conf
sudo wg-quick down ./wg0.conf
```

## Run the Example Against the Local Peer

With the peer up, run the client with the generated keys:

```sh
cargo run -p std-xarxa -- client 127.0.0.1:51820 "$(cat client.key)" "$(cat server.pub)"
```

The client uses inner address `10.0.0.2/24` and sends a UDP ping to
`10.0.0.1:7777`; run a UDP echo server on that address to see the reply.
