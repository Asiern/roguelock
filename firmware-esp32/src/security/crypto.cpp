#include "security/crypto.h"

namespace rl::crypto {

bool init() { return psa_crypto_init() == PSA_SUCCESS; }

bool random(uint8_t *out, size_t n) {
  return psa_generate_random(out, n) == PSA_SUCCESS;
}

bool sha256(const uint8_t *data, size_t n, uint8_t out[32]) {
  size_t len = 0;
  return psa_hash_compute(PSA_ALG_SHA_256, data, n, out, 32, &len) == PSA_SUCCESS &&
         len == 32;
}

static bool importHmacKey(const uint8_t *key, size_t keyLen, psa_key_usage_t usage,
                          psa_key_id_t &id) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&attr, PSA_BYTES_TO_BITS(keyLen));
  psa_set_key_usage_flags(&attr, usage);
  psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
  return psa_import_key(&attr, key, keyLen, &id) == PSA_SUCCESS;
}

bool hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *data, size_t n,
                uint8_t out[32]) {
  psa_key_id_t id = PSA_KEY_ID_NULL;
  if (!importHmacKey(key, keyLen, PSA_KEY_USAGE_SIGN_MESSAGE, id)) return false;
  size_t len = 0;
  psa_status_t st =
      psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, n, out, 32, &len);
  psa_destroy_key(id);
  return st == PSA_SUCCESS && len == 32;
}

bool hmacSha256Verify(const uint8_t *key, size_t keyLen, const uint8_t *data,
                      size_t n, const uint8_t *mac, size_t macLen) {
  psa_key_id_t id = PSA_KEY_ID_NULL;
  if (!importHmacKey(key, keyLen, PSA_KEY_USAGE_VERIFY_MESSAGE, id)) return false;
  psa_status_t st = psa_mac_verify(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, n, mac, macLen);
  psa_destroy_key(id);
  return st == PSA_SUCCESS;
}

bool constantTimeEqual(const uint8_t *a, const uint8_t *b, size_t n) {
  uint8_t diff = 0;
  for (size_t i = 0; i < n; ++i) diff |= a[i] ^ b[i];
  return diff == 0;
}

bool importAesGcmKey(const uint8_t key[16], psa_key_id_t &id) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, 128);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
  psa_set_key_algorithm(&attr, PSA_ALG_GCM);
  return psa_import_key(&attr, key, 16, &id) == PSA_SUCCESS;
}

void destroyKey(psa_key_id_t &id) {
  if (id != PSA_KEY_ID_NULL) psa_destroy_key(id);
  id = PSA_KEY_ID_NULL;
}

} // namespace rl::crypto
