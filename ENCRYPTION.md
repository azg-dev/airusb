# TLS-PSK encryption for AirUSB (EXPERIMENTAL)

**Branch:** `psk-tls-device`
**Status: not yet compiled or flashed on hardware.** This branch is a
testable starting point, not a finished feature. The first bench session
below is part of the work, not a formality.

## What this does

Wraps the USB/IP TCP stream (port 3240) in TLS 1.2 with a pre-shared key
(PSK), using mbedTLS from ESP-IDF. PSK-only cipher suites: no certificates,
no RSA, no elliptic curves anywhere in the handshake.

- `TLS-PSK-WITH-AES-256-GCM-SHA384` (preferred)
- `TLS-PSK-WITH-AES-128-GCM-SHA256` (fallback)

TLS 1.2 is pinned deliberately (min == max == 1.2). TLS 1.3's `psk_dhe_ke`
mode negotiates an elliptic-curve group by default, and mbedTLS's non-ECC
`ffdhe` groups are a build-time configuration task rather than turnkey.
TLS 1.2 PSK suites are the only mode that is PSK-only by construction in
stock ESP-IDF. If you later want forward secrecy without curves, that means
TLS 1.2 DHE (finite-field) suites or a verified TLS 1.3 `ffdhe` build —
both are separate experiments, not this branch.

## Threat model, stated plainly

- Today USB/IP has no authentication or encryption: the router and any
  device on the same LAN segment can read or inject print/scan traffic.
- With this branch, a device without the PSK cannot read or inject the
  USB/IP stream, and a wrong key fails the handshake.
- **No forward secrecy.** PSK-only key exchange (`psk_ke` semantics) means
  an attacker who later learns the key can decrypt sessions they recorded
  earlier. Use a unique random key per device, store it in ESPHome
  `secrets.yaml` (gitignored), and rotate it if a device or PC is
  compromised.
- This encrypts the PC-to-board link only. It does nothing for Wi-Fi
  association, mDNS, or the USB side.

## How to enable

1. Generate a unique random key: `openssl rand -hex 32`, put it in
   `secrets.yaml` as `usbip_tls_psk`.
2. Uncomment in `airusb.yaml`:
   ```yaml
   usbip:
     tls_psk: true
     tls_psk_identity: "airusb"        # per-device identity is fine too
     tls_psk_key: !secret usbip_tls_psk
   ```
3. Build and flash as usual.
4. The PC can no longer attach directly. It needs the TLS-PSK proxy from
   the `psk-tls-host` branch (stunnel config for Windows and Linux), then
   `usbip attach -r 127.0.0.1 -b 1-1` against the local proxy.

## Known behavior changes when TLS is on

- **Attach preemption is disabled.** Upstream peeks at a new connection's
  first bytes to let a same-PC `OP_REQ_IMPORT` take over a stale session.
  Pre-handshake those bytes are a TLS ClientHello, so the sniff cannot
  work. Safe default chosen: an attached session is never preempted; wait
  for the 90 s keepalive timeout or detach cleanly first.
- The handshake runs on accept, bounded at 5 s, in the ESPHome main loop.
  A failed handshake just closes the connection.
- mbedTLS record overhead and software GHASH will cost throughput. The
  upstream ~400 KB/s ceiling and the S3's hardware AES suggest headroom,
  but **no number here is measured yet** — treat throughput as unknown
  until the bench tests below.

## ESP-IDF / mbedTLS config (required, verified against ESP-IDF v5.4.2 Kconfig)

PSK ciphersuites are NOT in the stock ESP-IDF build: `MBEDTLS_PSK_MODES`
defaults to `n` and `MBEDTLS_KEY_EXCHANGE_PSK` defaults to `n` under it
(esp-idf/components/mbedtls/Kconfig). The build will not contain these
suites unless you add:

```yaml
esp32:
  framework:
    sdkconfig_options:
      CONFIG_MBEDTLS_PSK_MODES: y
      CONFIG_MBEDTLS_KEY_EXCHANGE_PSK: y
      # ECC-PSK suites default to y once PSK_MODES is on; our cipher list
      # already excludes them, this removes them from the build entirely:
      CONFIG_MBEDTLS_KEY_EXCHANGE_ECDHE_PSK: n
```

Note the option names carry no `_ENABLED` suffix in ESP-IDF 5.x Kconfig;
the generated sdkconfig entries are `CONFIG_MBEDTLS_PSK_MODES` etc.

## Bench test checklist (what "tested" must mean here)

1. Build with ESPHome 2026.3+, flash over serial.
2. Handshake: run the loopback-verified stunnel client from `psk-tls-host`
   against the board. Confirm the log line shows one of the two PSK suites
   and TLS 1.2, nothing else.
3. Negative tests: wrong key fails; a plain (non-TLS) `usbip list -r`
   fails; a TLS 1.3-only client fails.
4. Attach a real printer over the tunnel; print a test page; detach and
   re-attach.
5. Measure print throughput vs the unencrypted baseline and record both.
6. Scanner, if available: sustained bulk-IN stream for 5 minutes.
7. Reconnect behavior: kill the tunnel mid-print, restart it, confirm the
   board recovers without a reboot.

Report numbers back into this file before considering a merge to main.
