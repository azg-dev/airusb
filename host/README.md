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

Verified on 2026-12-12 by `test-loopback.sh` (OpenSSL 3.0.2, no hardware):

- TLS 1.2 PSK handshake succeeds with the correct key.
- Wrong key is rejected.
- Non-PSK (certificate) cipher is rejected — the policy is PSK-only.
- TLS 1.3-only client is rejected — 1.2 is pinned, matching the firmware
  (TLS 1.3 `psk_dhe_ke` would negotiate an elliptic-curve group by default).
- Data flows through the tunnel (echo probe).

Not yet verified:

- **stunnel itself** was not part of the loopback run (no stunnel binary on
  the test machine; an OpenSSL client stood in). The config values mirror the
  tested policy, but run stunnel against the loopback server once before
  pointing it at the board.
- Everything on real hardware: handshake time on the ESP32-S3, print/scan
  throughput through the tunnel, reconnect behavior. See the bench checklist
  in ENCRYPTION.md on the `psk-tls-device` branch.

## Loopback test

`bash host/test-loopback.sh` (needs OpenSSL 3.x). Stands up a local TLS
server with exactly the firmware's cipher policy and runs the five checks
above. No hardware needed.
