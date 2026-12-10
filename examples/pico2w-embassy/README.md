# Raspberry Pi Pico 2 W (`embassy-rs` + `smoltcp`) Example

Runs `wg-smoltcp::WgDevice` on a Pico 2 W (RP2350 + CYW43439 Wi-Fi) using `embassy-rp` and `embassy-net` for the outer Wi-Fi UDP socket (`:51820`) and `smoltcp` (`Medium::Ip`, `10.0.0.2/24`) for the inner WireGuard stack:

- ICMP echo reply (`ping 10.0.0.2`)
- HTTP server on TCP `:80` (`curl http://10.0.0.2/`)
- UDP echo server on `:7777` (`nc -u 10.0.0.2 7777`)

## macOS Prerequisites

```sh
rustup target add thumbv8m.main-none-eabihf
cargo install probe-rs-tools
brew install wireguard-tools wireguard-go
```

Connect the Pico 2 W to a CMSIS-DAP debug probe and verify `probe-rs list` sees it.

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
cd examples/pico2w-embassy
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
