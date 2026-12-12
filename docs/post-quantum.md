# Post-Quantum Status

`wg-proto` implements WireGuard v1 as specified. WireGuard v1 is not post-quantum
secure: its key exchange and static authentication use X25519, which Shor's
algorithm breaks.

## Current primitives

| Purpose                   | Primitive                   | PQ status                      |
| ------------------------- | --------------------------- | ------------------------------ |
| Key exchange              | X25519                      | Vulnerable                     |
| Static key authentication | X25519                      | Vulnerable                     |
| AEAD                      | ChaCha20-Poly1305 (256-bit) | Safe                           |
| Hash / KDF / MAC          | BLAKE2s-256                 | Safe                           |
| PSK mixing                | `kdf3` over a 32-byte PSK   | Safe, if the PSK is PQ-derived |
