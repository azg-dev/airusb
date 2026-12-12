// EXPERIMENTAL — TLS-PSK transport for the USB/IP socket (psk-tls-device branch).
//
// Status: written against the ESP-IDF mbedTLS 3.x API but NOT yet compiled or
// flashed on hardware. Read ENCRYPTION.md in this branch before enabling.
//
// Design constraints (from the threat model in ENCRYPTION.md):
//  - Pre-shared key only: no certificates, no RSA, no elliptic curves.
//  - TLS 1.2 pinned (min == max == TLS1.2) with PSK-only AEAD cipher suites.
//    TLS 1.3 is deliberately excluded here: its psk_dhe_ke mode negotiates an
//    elliptic-curve group by default, and mbedTLS's non-ECC ffdhe groups are a
//    build-time configuration task, not turnkey. TLS 1.2 PSK suites are the
//    only mode that is PSK-only by construction in stock ESP-IDF.
#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/net_sockets.h"  // MBEDTLS_ERR_NET_SEND_FAILED / MBEDTLS_ERR_NET_RECV_FAILED

namespace esphome {
namespace usbip {

// Server-side TLS 1.2 PSK wrapper around one already-accepted TCP fd.
// The fd stays owned by the caller and must be non-blocking.
class TlsPskServer {
 public:
  TlsPskServer() = default;
  ~TlsPskServer() { this->teardown(); }

  // Configure contexts. Cheap; call once per connection before handshake().
  // dhe=false -> TLS_PSK_* suites (psk_ke: no forward secrecy, cheap).
  // dhe=true  -> TLS_DHE_PSK_* suites (finite-field DH-2048 adds forward
  // secrecy, still PSK authentication, still no elliptic curves). A/B
  // candidate; see ENCRYPTION-DHE.md.
  bool init(const std::string &identity, const std::vector<uint8_t> &psk, bool dhe = false);

  // Run the TLS handshake. Bounded by timeout_ms; yields to lower-priority
  // tasks while waiting so the main loop does not starve Wi-Fi.
  bool handshake(int fd, uint32_t timeout_ms);

  // One byte at a time read for protocol peeks.
  // Returns 1 on byte read, 0 on no data right now, -1 on close/fatal error.
  int read_byte(uint8_t *out);

  // Stream read. Returns >0 bytes read, 0 on would-block, -1 on close/fatal.
  int read(uint8_t *buf, size_t len);

  // Write all bytes (loops internally). false on error or timeout.
  bool write_all(const uint8_t *buf, size_t len, uint32_t timeout_ms);

  void teardown();
  bool active() const { return this->active_; }

 private:
  static int send_cb_(void *ctx, const unsigned char *buf, size_t len);
  static int recv_cb_(void *ctx, unsigned char *buf, size_t len);

  std::string identity_;            // kept so the PSK config never dangles
  std::vector<uint8_t> psk_;        // same
  bool dhe_{false};

  mbedtls_entropy_context entropy_{};
  mbedtls_ctr_drbg_context ctr_drbg_{};
  mbedtls_ssl_config conf_{};
  mbedtls_ssl_context ssl_{};
  int fd_{-1};
  bool initialized_{false};
  bool active_{false};
};

}  // namespace usbip
}  // namespace esphome
