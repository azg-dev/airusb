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

bool TlsPskServer::init(const std::string &identity, const std::vector<uint8_t> &psk) {
  this->teardown();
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

  mbedtls_ssl_conf_ciphersuites(&this->conf_, kPskOnlySuites);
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
  ESP_LOGI(TLS_TAG, "TLS 1.2 PSK handshake OK, suite: %s", mbedtls_ssl_get_ciphersuite(&this->ssl_));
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
