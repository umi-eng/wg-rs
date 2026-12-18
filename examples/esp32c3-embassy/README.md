# ESP32-C3 (`embassy-rs` + `smoltcp`) Example

Runs `wg-smoltcp::WgDevice` on an ESP32-C3 using `esp-hal`, `esp-radio`, `esp-rtos`, and `embassy-net` for the outer Wi-Fi UDP socket (`:51821`) and `smoltcp` (`Medium::Ip`, `10.0.1.2/24`) for the inner WireGuard stack:

- ICMP echo reply (`ping 10.0.1.2`)
- HTTP server on TCP `:80` (`curl http://10.0.1.2/`)
- UDP echo server on `:7777` (`nc -u 10.0.1.2 7777`)

The inner subnet is `10.0.1.0/24` and the outer UDP port is `51821` so it can coexist with the Pico 2 W example (`10.0.0.0/24`, port `51820`).

## macOS Prerequisites

```sh
rustup target add riscv32imc-unknown-none-elf
cargo install espflash
brew install wireguard-tools wireguard-go
```

Connect the ESP32-C3 over USB Serial/JTAG or USB-UART (or through the Pico debugprobe's UART bridge) and verify `espflash board-info --port <port>` sees it. If `espflash` cannot auto-detect the port, set `ESPFLASH_PORT=/dev/cu.usbmodem...` or pass `--port`.

## Benchmarks

`--features bench` times every WireGuard primitive at boot and logs it over the serial console:

```sh
cargo run --release --features bench
```

ESP32-C3 at 160 MHz, software crypto:

| Operation                           | Cost     |
| ----------------------------------- | -------- |
| BLAKE2s-256, 128 B                  | 36.7 µs  |
| BLAKE2s MAC-128, 148 B              | 70.0 µs  |
| ChaCha20-Poly1305 encrypt, 128 B    | 90.4 µs  |
| ChaCha20-Poly1305 encrypt, 1280 B   | 630.2 µs |
| Tunnel encrypt, 84 B inner packet   | 84.3 µs  |
| Tunnel encrypt, 1200 B inner packet | 596.8 µs |
| X25519 DH                           | 31.7 ms  |
| Handshake initiation                | 67.3 ms  |

A transport packet costs ~85 µs and a handshake initiation ~67 ms.

Runtime latency is logged per request (`HTTP <n>B request, response queued in <t> us`);
`ESP_LOG=debug` also reports WireGuard decapsulation time per datagram.

For code size, always measure the release build — `cargo bloat` defaults to debug,
where `blake2` alone reports 83 KiB instead of its 4.1 KiB in release:

```sh
cargo bloat --release -n 10
```

## 1. Generate Keys

```sh
MAC_PRIV=$(wg genkey)
MAC_PUB=$(printf '%s' "$MAC_PRIV" | wg pubkey)
ESP_PRIV=$(wg genkey)
ESP_PUB=$(printf '%s' "$ESP_PRIV" | wg pubkey)

# Hex keys for ESP32-C3 build env
ESP_PRIV_HEX=$(printf '%s' "$ESP_PRIV" | base64 -d | xxd -p -c 32)
MAC_PUB_HEX=$(printf '%s' "$MAC_PUB" | base64 -d | xxd -p -c 32)
```

## 2. Flash and Run the ESP32-C3

```sh
cd examples/esp32c3-embassy
WIFI_SSID="your-ssid" \
WIFI_PASSWORD="your-password" \
WG_PRIVATE_KEY="$ESP_PRIV_HEX" \
WG_PEER_PUBLIC_KEY="$MAC_PUB_HEX" \
cargo run --release
```

(`WG_ENDPOINT="<mac_ip>:51821"` is optional; if omitted, the ESP32-C3 waits for your Mac to initiate the handshake.)

Note the `Wi-Fi IPv4: <esp_ip>/...` line printed in the serial logs.

## 3. Bring Up WireGuard on macOS (`wg-quick`)

Create `/tmp/wg-esp32c3.conf`:

```ini
[Interface]
PrivateKey = <MAC_PRIV>
Address = 10.0.1.1/24
ListenPort = 51821

[Peer]
PublicKey = <ESP_PUB>
Endpoint = <esp_ip>:51821
AllowedIPs = 10.0.1.2/32
PersistentKeepalive = 25
```

Bring up the tunnel:

```sh
sudo wg-quick up /tmp/wg-esp32c3.conf
```

## 4. Interact With the ESP32-C3 Over WireGuard

```sh
ping -c 3 10.0.1.2
curl http://10.0.1.2/
echo "hello esp32" | nc -u -w 2 10.0.1.2 7777
```

Tear down when finished:

```sh
sudo wg-quick down /tmp/wg-esp32c3.conf
```
