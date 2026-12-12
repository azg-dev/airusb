# Securing an AirUSB link

USB/IP (port 3240) has no authentication or encryption of its own. Until an
encrypted tunnel is proven on hardware, protect the link at the network
layer. This is the interim posture; the `psk-tls-device` + `psk-tls-host`
branches are the end-to-end fix being tested.

## Today, no build needed

1. **Isolate the board.** Put it (and untrusted IoT generally) on a guest
   network or a separate VLAN/SSID, and only allow the PC that prints/scans
   to reach it. Most routers can isolate clients on a guest SSID; on
   OpenWrt/pfSense-class gear use a VLAN with a firewall rule allowing only
   the PC -> board on TCP 3240.
2. **Treat everything else on the segment as able to read and inject
   traffic.** On a shared-password Wi-Fi network, other clients can observe
   or tamper with USB/IP frames; WPA2/WPA3 association alone does not give
   the USB/IP stream end-to-end protection.
3. **Keep mDNS advertisement in mind.** `_usbip._tcp` tells the segment a
   board exists. Isolation (step 1) bounds who can see it.
4. **Firmware updates:** keep the OTA password long and random; it is the
   only write-path guard the stock setup has.

## When the TLS-PSK branches are bench-proven

- Wrap the stream in TLS 1.2 PSK (branches above). What it adds: a device
  without the key can no longer read or inject the USB/IP stream, and a
  wrong key fails the handshake.
- What it does not add: forward secrecy. PSK-only key exchange means a key
  learned later can decrypt earlier recorded sessions. So:
  - unique random 32-byte key per board (`openssl rand -hex 32`),
  - key lives only in `secrets.yaml` (gitignored) and the stunnel secrets
    file (mode 600) — never hard-coded, never reused across boards,
  - rotate the key if a board or PC is compromised.
- Keep the network isolation anyway; it is free defense in depth.

## Key hygiene quick reference

| Do | Don't |
| --- | --- |
| `openssl rand -hex 32` per board | reuse one key across boards |
| `secrets.yaml` / `psk-secrets.txt` (600) | commit keys, paste them in chats/issues |
| rotate on compromise | share a board's key beyond its one PC |
