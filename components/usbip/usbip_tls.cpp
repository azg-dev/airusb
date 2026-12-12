// EXPERIMENTAL — see header and ENCRYPTION.md. Not yet compiled on hardware.
#include "usbip_tls.h"

#include <cstring>
#include <sys/socket.h>
#include <errno.h>
#include <unistd.h>

#include "esp_log.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *const TLS_TAG = "usbip_tls";

namespace esphome {
namespace usbip {

// PSK-only, AEAD, no RSA/DHE/ECDHE anywhere in the list. AES-GCM uses the
// ESP32-S3 hardware AES engine for the block primitive; GHASH is software.
// Order matters: the server picks the first mutually supported suite.
static const int kPskOnlySuites[] = {
    MBEDTLS_TLS_PSK_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256,
    0,
};

// A/B candidate: DHE-PSK suites. Same PSK authentication, plus finite-field
// Diffie-Hellman (RFC 3526 2048-bit group) for forward secrecy. No ECC.
// Handshake cost on the ESP32-S3 is unmeasured and expected to be far higher
// (big-integer DH vs symmetric only) — that is the A/B question.
static const int kDhePskSuites[] = {
    MBEDTLS_TLS_DHE_PSK_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_DHE_PSK_WITH_AES_128_GCM_SHA256,
    0,
};

// RFC 3526 2048-bit MODP group prime, generator 2.
static const uint8_t kRfc3526P2048[] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2,
    0x21, 0x68, 0xC2, 0x34, 0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1,
    0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74, 0x02, 0x0B, 0xBE, 0xA6,
    0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D,
    0xF2, 0x5F, 0x14, 0x37, 0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45,
    0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6, 0xF4, 0x4C, 0x42, 0xE9,
    0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11,
    0x7C, 0x4B, 0x1F, 0xE6, 0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D,
    0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05, 0x98, 0xDA, 0x48, 0x36,
    0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56,
    0x20, 0x85, 0x52, 0xBB, 0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D,
    0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04, 0xF1, 0x74, 0x6C, 0x08,
    0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2,
    0xEC, 0x07, 0xA2, 0x8F, 0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9,
    0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18, 0x39, 0x95, 0x49, 0x7C,
    0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF,
};
static const uint8_t kRfc3526G[] = {2};

int TlsPskServer::send_cb_(void *ctx, const unsigned char *buf, size_t len) {
  int fd = *static_cast<int *>(ctx);
  ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return MBEDTLS_ERR_SSL_WANT_WRITE;
    return MBEDTLS_ERR_NET_SEND_FAILED;
  }
  return (int) n;
}

int TlsPskServer::recv_cb_(void *ctx, unsigned char *buf, size_t len) {
  int fd = *static_cast<int *>(ctx);
  ssize_t n = recv(fd, buf, len, 0);
  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return MBEDTLS_ERR_SSL_WANT_READ;
    return MBEDTLS_ERR_NET_RECV_FAILED;
  }
  if (n == 0) return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
  return (int) n;
}

bool TlsPskServer::init(const std::string &identity, const std::vector<uint8_t> &psk, bool dhe) {
  this->teardown();
  this->dhe_ = dhe;
  if (psk.empty()) {
    ESP_LOGE(TLS_TAG, "TLS-PSK enabled but no key configured");
    return false;
  }
  this->identity_ = identity;
  this->psk_ = psk;

  mbedtls_ssl_init(&this->ssl_);
  mbedtls_ssl_config_init(&this->conf_);
  mbedtls_ctr_drbg_init(&this->ctr_drbg_);
  mbedtls_entropy_init(&this->entropy_);

  int ret = mbedtls_ctr_drbg_seed(&this->ctr_drbg_, mbedtls_entropy_func, &this->entropy_, nullptr, 0);
  if (ret != 0) {
    ESP_LOGE(TLS_TAG, "ctr_drbg_seed failed: -0x%04x", -ret);
    this->teardown();
    return false;
  }

  ret = mbedtls_ssl_config_defaults(&this->conf_, MBEDTLS_SSL_IS_SERVER,
                                    MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
  if (ret != 0) {
    ESP_LOGE(TLS_TAG, "ssl_config_defaults failed: -0x%04x", -ret);
    this->teardown();
    return false;
  }

  // Pin TLS 1.2 exactly. See header comment for why TLS 1.3 is excluded.
  // Use the TLS-version setters, not the deprecated major/minor ones:
  // ESP-IDF builds mbedTLS with MBEDTLS_DEPRECATED_REMOVED, so
  // mbedtls_ssl_conf_min/max_version() are declared but not linked.
  mbedtls_ssl_conf_min_tls_version(&this->conf_, MBEDTLS_SSL_VERSION_TLS1_2);
  mbedtls_ssl_conf_max_tls_version(&this->conf_, MBEDTLS_SSL_VERSION_TLS1_2);

  mbedtls_ssl_conf_ciphersuites(&this->conf_, dhe ? kDhePskSuites : kPskOnlySuites);
  if (dhe) {
    int dret = mbedtls_ssl_conf_dh_param_bin(&this->conf_, kRfc3526P2048, sizeof(kRfc3526P2048),
                                             kRfc3526G, sizeof(kRfc3526G));
    if (dret != 0) {
      ESP_LOGE(TLS_TAG, "conf_dh_param_bin failed: -0x%04x", -dret);
      this->teardown();
      return false;
    }
  }
  mbedtls_ssl_conf_authmode(&this->conf_, MBEDTLS_SSL_VERIFY_NONE);  // no certs exist in PSK mode
  mbedtls_ssl_conf_rng(&this->conf_, mbedtls_ctr_drbg_random, &this->ctr_drbg_);

  ret = mbedtls_ssl_conf_psk(&this->conf_, this->psk_.data(), this->psk_.size(),
                             reinterpret_cast<const unsigned char *>(this->identity_.data()),
                             this->identity_.size());
  if (ret != 0) {
    ESP_LOGE(TLS_TAG, "conf_psk failed: -0x%04x", -ret);
    this->teardown();
    return false;
  }

  ret = mbedtls_ssl_setup(&this->ssl_, &this->conf_);
  if (ret != 0) {
    ESP_LOGE(TLS_TAG, "ssl_setup failed: -0x%04x", -ret);
    this->teardown();
    return false;
  }

  this->initialized_ = true;
  return true;
}

bool TlsPskServer::handshake(int fd, uint32_t timeout_ms) {
  if (!this->initialized_) return false;
  this->fd_ = fd;
  mbedtls_ssl_set_bio(&this->ssl_, &this->fd_, &TlsPskServer::send_cb_, &TlsPskServer::recv_cb_, nullptr);

  int64_t deadline = esp_timer_get_time() + (int64_t) timeout_ms * 1000;
  int ret;
  while ((ret = mbedtls_ssl_handshake(&this->ssl_)) != 0) {
    if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
      ESP_LOGW(TLS_TAG, "handshake failed: -0x%04x", -ret);
      return false;
    }
    if (esp_timer_get_time() > deadline) {
      ESP_LOGW(TLS_TAG, "handshake timed out");
      return false;
    }
    esp_task_wdt_reset();
    vTaskDelay(pdMS_TO_TICKS(1));
  }
  this->active_ = true;
  ESP_LOGI(TLS_TAG, "TLS 1.2 %s handshake OK, suite: %s", this->dhe_ ? "DHE-PSK" : "PSK",
           mbedtls_ssl_get_ciphersuite(&this->ssl_));
  return true;
}

int TlsPskServer::read(uint8_t *buf, size_t len) {
  if (!this->active_) return -1;
  int ret = mbedtls_ssl_read(&this->ssl_, buf, len);
  if (ret > 0) return ret;
  if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) return 0;
  if (ret == 0 || ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
    ESP_LOGI(TLS_TAG, "TLS peer closed");
    this->active_ = false;
    return -1;
  }
  ESP_LOGW(TLS_TAG, "ssl_read failed: -0x%04x", -ret);
  this->active_ = false;
  return -1;
}

int TlsPskServer::read_byte(uint8_t *out) {
  int r = this->read(out, 1);
  return r == 1 ? 1 : r;  // 1 byte, 0 would-block, -1 closed/fatal
}

bool TlsPskServer::write_all(const uint8_t *buf, size_t len, uint32_t timeout_ms) {
  if (!this->active_) return false;
  int64_t deadline = esp_timer_get_time() + (int64_t) timeout_ms * 1000;
  size_t off = 0;
  while (off < len) {
    int ret = mbedtls_ssl_write(&this->ssl_, buf + off, len - off);
    if (ret > 0) {
      off += ret;
      continue;
    }
    if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      if (esp_timer_get_time() > deadline) {
        ESP_LOGW(TLS_TAG, "TLS write timeout (%zu/%zu bytes)", off, len);
        return false;
      }
      esp_task_wdt_reset();
      vTaskDelay(pdMS_TO_TICKS(1));
      continue;
    }
    ESP_LOGW(TLS_TAG, "ssl_write failed: -0x%04x", -ret);
    this->active_ = false;
    return false;
  }
  return true;
}

void TlsPskServer::teardown() {
  if (this->active_) {
    mbedtls_ssl_close_notify(&this->ssl_);  // best-effort; peer may be gone
  }
  this->active_ = false;
  if (this->initialized_) {
    mbedtls_ssl_free(&this->ssl_);
    mbedtls_ssl_config_free(&this->conf_);
    mbedtls_ctr_drbg_free(&this->ctr_drbg_);
    mbedtls_entropy_free(&this->entropy_);
    this->initialized_ = false;
  }
  this->fd_ = -1;
}

}  // namespace usbip
}  // namespace esphome
