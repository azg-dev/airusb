# A/B candidate: DHE-PSK (forward secrecy without elliptic curves)

**Branch:** `dhe-psk-device` (builds on `psk-tls-device`)
**Status: not yet compiled or flashed. Loopback-verified on the host side.**

## The A/B question

Both modes keep the same PSK authentication and stay TLS 1.2 with AEAD
suites. They differ only in key exchange:

| | A: `tls_psk: true` (psk-tls-device) | B: `tls_psk: true` + `tls_dhe: true` (this branch) |
| --- | --- | --- |
| Suites | TLS_PSK_WITH_AES_256/128_GCM_SHA | TLS_DHE_PSK_WITH_AES_256/128_GCM_SHA |
| Key exchange | PSK only (`psk_ke`) | Finite-field DH-2048 (RFC 3526 group) + PSK |
| Elliptic curves | none | none |
| Forward secrecy | **no** | **yes** |
| Handshake cost | symmetric ops only | big-integer DH-2048 on the S3 — **unmeasured, expected seconds-class** |

B answers A's one real weakness (a stolen key exposes recorded sessions).
Whether B is practical depends on handshake time and reconnect behavior on
the actual board — that is what the A/B bench test decides.

## Platform support (verified, not assumed)

- Kconfig (ESP-IDF v5.4.2) defaults `MBEDTLS_KEY_EXCHANGE_DHE_PSK` to `y`
  once `MBEDTLS_PSK_MODES: y` — BUT an actual ESPHome build shows the
  ESPHome base sdkconfig overrides this: `CONFIG_MBEDTLS_DHM_C is not set`
  and DHE-PSK is absent. Both must be forced explicitly (below). Verified
  against a real build's generated sdkconfig, not just Kconfig.
- Server DH group set with `mbedtls_ssl_conf_dh_param_bin` (RFC 3526
  2048-bit, embedded in usbip_tls.cpp).
- Host side, loopback-verified on 2026-12-12 (OpenSSL 3.0.2 + stunnel 5.82
  built from source): `DHE-PSK-AES256-GCM-SHA384` negotiated, and data
  passed through a real stunnel client proxy configured with
  `ciphers = DHE-PSK-AES256-GCM-SHA384` and the same PSKsecrets file.

## sdkconfig (this branch)

```yaml
esp32:
  framework:
    sdkconfig_options:
      CONFIG_MBEDTLS_PSK_MODES: y
      CONFIG_MBEDTLS_KEY_EXCHANGE_PSK: y      # keep for A or A/B builds
      CONFIG_MBEDTLS_DHM_C: y                 # NOT set in ESPHome's base config
      CONFIG_MBEDTLS_KEY_EXCHANGE_DHE_PSK: y
      CONFIG_MBEDTLS_KEY_EXCHANGE_ECDHE_PSK: n
```

## Bench checklist (decides A vs B)

1. Build both configs, flash A, measure: handshake wall time (log stamps),
   attach/print/detach, print throughput vs plaintext baseline.
2. Flash B, same measurements. Compare handshake time — B only wins if the
   delay is tolerable on every connect (including the 90 s keepalive
   recovery path).
3. Reconnect test on B: kill stunnel mid-print, restart, confirm recovery.
4. Record numbers here before any merge.
