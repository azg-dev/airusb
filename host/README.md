# AirUSB TLS-PSK host side (EXPERIMENTAL)

**Branch:** `psk-tls-host`
Pairs with the firmware on branch `psk-tls-device`. The board speaks
TLS 1.2 PSK-only; stock usbip clients do not, so the PC attaches through a
local TLS proxy:

```
usbip client  ->  127.0.0.1:3240 (stunnel)  ->  TLS 1.2 PSK  ->  board:3240
```

## Setup

1. Flash the `psk-tls-device` firmware with `tls_psk: true` and a unique
   random key (`openssl rand -hex 32`) in the board's `secrets.yaml`.
2. Install stunnel: Windows installer from stunnel.org, or
   `sudo apt install stunnel4` on Debian/Ubuntu.
3. Copy `psk-secrets.example` to `psk-secrets.txt` and paste the same key
   (`chmod 600` on Linux).
4. Edit `stunnel-airusb.conf`: set `connect` to the board's name or IP.
5. Run stunnel with that config.
6. Attach through the proxy: `usbip list -r 127.0.0.1`,
   `usbip attach -r 127.0.0.1 -b 1-1` (same on Windows usbip-win2 and Linux).

## What is verified vs not

Verified on 2026-12-12, no hardware, OpenSSL 3.0.2:

- `test-loopback.sh` (OpenSSL endpoints): TLS 1.2 PSK handshake succeeds
  with the correct key; wrong key rejected; non-PSK (certificate) cipher
  rejected; TLS 1.3-only client rejected (1.2 pinned, matching the
  firmware); data flows through the tunnel (echo probe). 5/5 pass.
- `test-stunnel-loopback.sh` (a REAL stunnel client proxy — stunnel 5.82
  built from source, same config shape as `stunnel-airusb.conf`): data
  passes through the tunnel with the correct key, and a wrong key produces
  a TLS alert with zero bytes passed (fail closed). 4/4 pass, covering both
  `PSK-AES256-GCM-SHA384` and `DHE-PSK-AES256-GCM-SHA384` (the
  dhe-psk-device A/B candidate).

Not yet verified:

- Everything on real hardware: the firmware build is compile-tested but not
  flashed; handshake time on the ESP32-S3, print/scan throughput through
  the tunnel, and reconnect behavior are all open. See the bench checklist
  in ENCRYPTION.md on the `psk-tls-device` branch.

## Loopback tests

`bash host/test-loopback.sh` (needs OpenSSL 3.x) checks the cipher policy
against a local server. `bash host/test-stunnel-loopback.sh` (needs
stunnel, OpenSSL 3.x, socat; set STUNNEL_BIN if stunnel is not on PATH)
runs the full proxy chain — the exact setup the PC will run. Neither needs
hardware.
