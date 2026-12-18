# Raspberry Pi Pico 2 W (`RTIC` + `smoltcp`) Example

Runs `wg-smoltcp::WgDevice` on a Pico 2 W (RP2350 + CYW43439) using **RTIC** as the
executor, with `embassy-rp`/`embassy-time` still providing the HAL and time driver.
The outer Wi-Fi UDP socket (`:51820`) is provided by `embassy-net`; the inner
WireGuard stack uses `smoltcp` (`Medium::Ip`, `10.0.0.2/24`):

- ICMP echo reply (`ping 10.0.0.2`)
- HTTP server on TCP `:80` (`curl http://10.0.0.2/`)
- UDP echo server on `:7777` (`nc -u 10.0.0.2 7777`)

This is the RTIC counterpart of [`pico2w-embassy`](../pico2w-embassy/): same hardware,
same behaviour, same WireGuard/smoltcp code, different scheduler.

## How the RTIC version is structured

| Task         | Role                                                     |
| ------------ | -------------------------------------------------------- |
| `init`       | Hardware init, WireGuard/smoltcp setup, spawns the tasks |
| `main_task`  | Wi-Fi join, DHCP wait, then the 1 ms poll loop           |
| `cyw43_task` | Drives the CYW43 runner (`runner.run()`)                 |
| `net_task`   | Drives the `embassy-net` runner (`runner.run()`)         |

All three are RTIC async tasks at priority 1, sharing the `SWI_IRQ_0` software-interrupt
dispatcher. `cyw43_task` and `net_task` are declared `local_task` because the CYW43 and
`embassy-net` runners are `!Send`; RTIC then lets `main_task` spawn them through its
`local_spawner` instead of requiring `Send` arguments.

All static state is declared with RTIC's `#[init(local = [...])]` syntax. Early
resources (`allowed`, byte buffers, `StackResources`) are initialized in place; the
resources that depend on earlier ones (`peers`, `wg_dev`, `iface`, `sockets`, handles,
and the `cyw43::State`/metadata storage) use `MaybeUninit::uninit()` and are written in
`init`. Each entry is its own static, so the `WgDevice -> Tunnel -> peers -> allowed`
borrow chain works without `StaticCell`. `init` returns `&'static mut` references to
the resources in the `Local` struct, and `main_task` moves those references out of
`ctx.local` once at startup.

Because no `embassy-executor` is linked, `embassy-time` is configured with
`embassy-time-queue-utils/generic-queue-16` rather than its default executor-integrated
timer queue.

## macOS Prerequisites

```sh
rustup target add thumbv8m.main-none-eabihf
cargo install probe-rs-tools
brew install wireguard-tools wireguard-go
```

Connect the Pico 2 W to a CMSIS-DAP debug probe and verify `probe-rs list` sees it.

## Benchmarks

`--features bench` times every WireGuard primitive at boot and logs it over RTT:

```sh
cargo run --release --features bench
```

RP2350 at 150 MHz, software crypto:

| Operation                           | Cost    |
| ----------------------------------- | ------- |
| BLAKE2s-256, 128 B                  | 29 µs   |
| BLAKE2s MAC-128, 148 B              | 54 µs   |
| ChaCha20-Poly1305 encrypt, 128 B    | 67 µs   |
| ChaCha20-Poly1305 encrypt, 1280 B   | 465 µs  |
| Tunnel encrypt, 84 B inner packet   | 62 µs   |
| Tunnel encrypt, 1200 B inner packet | 439 µs  |
| X25519 DH                           | 14.8 ms |
| Handshake initiation                | 30.8 ms |

A transport packet costs ~60 µs and a handshake ~60-90 ms (4 X25519 runs per side).

Runtime latency is logged per request (`HTTP <n>B request, response queued in <t> us`);
`DEFMT_LOG=debug` also reports WireGuard decapsulation time per datagram.

For code size, always measure the release build — `cargo bloat` defaults to debug,
where `blake2` alone reports 83 KiB instead of its 4.1 KiB in release:

```sh
cargo bloat --release -n 10
```

## 1. Generate Keys

```sh
MAC_PRIV=$(wg genkey)
MAC_PUB=$(printf '%s' "$MAC_PRIV" | wg pubkey)
PICO_PRIV=$(wg genkey)
PICO_PUB=$(printf '%s' "$PICO_PRIV" | wg pubkey)

# Hex keys for Pico 2 W build env
PICO_PRIV_HEX=$(printf '%s' "$PICO_PRIV" | base64 -d | xxd -p -c 32)
MAC_PUB_HEX=$(printf '%s' "$MAC_PUB" | base64 -d | xxd -p -c 32)
```

## 2. Flash and Run the Pico 2 W

```sh
cd examples/pico2w-rtic
WIFI_SSID="your-ssid" \
WIFI_PASSWORD="your-password" \
WG_PRIVATE_KEY="$PICO_PRIV_HEX" \
WG_PEER_PUBLIC_KEY="$MAC_PUB_HEX" \
cargo run --release
```

(`WG_ENDPOINT="<mac_ip>:51820"` is optional; if omitted, the Pico waits for your Mac to initiate the handshake.)

Note the `Wi-Fi IPv4: <pico_ip>/...` line printed in the RTT logs.

## 3. Bring Up WireGuard on macOS (`wg-quick`)

Create `/tmp/wg-pico.conf`:

```ini
[Interface]
PrivateKey = <MAC_PRIV>
Address = 10.0.0.1/24
ListenPort = 51820

[Peer]
PublicKey = <PICO_PUB>
Endpoint = <pico_ip>:51820
AllowedIPs = 10.0.0.2/32
PersistentKeepalive = 25
```

Bring up the tunnel:

```sh
sudo wg-quick up /tmp/wg-pico.conf
```

## 4. Interact With the Pico Over WireGuard

```sh
ping -c 3 10.0.0.2
curl http://10.0.0.2/
echo "hello pico" | nc -u -w 2 10.0.0.2 7777
```

Tear down when finished:

```sh
sudo wg-quick down /tmp/wg-pico.conf
```

## Embassy vs RTIC

Both examples run the same application logic and produce nearly identical release
images. On the current toolchain the RTIC build measures 361.5 KiB `.text` / 34.7 KiB
`.bss`, versus 365.1 KiB `.text` / 34.8 KiB `.bss` for the embassy build. The
interesting differences are structural:

- **Scheduling**: embassy uses one executor with `spawner.spawn()`; RTIC uses
  priority-based software tasks on `SWI_IRQ_0`, with `local_task` for the `!Send`
  driver runners.
- **State**: RTIC declares the static state with `#[init(local = [...])]` and passes
  `&'static mut` references to `main_task` through the `Local` struct; embassy keeps
  the same state as locals in `main`.
- **Time**: both use `embassy-time`; RTIC needs the executor-agnostic timer queue.
- **Interrupts**: RTIC owns the vector-table entries for its dispatchers, while
  `bind_interrupts!` still installs the PIO/DMA/TRNG handlers.
