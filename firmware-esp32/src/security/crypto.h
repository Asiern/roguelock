#pragma once

#include <psa/crypto.h>

#include "common/bytes.h"

// Thin helpers over the PSA Crypto API (mbedTLS 4 / TF-PSA-Crypto).

namespace rl::crypto {

bool init();
bool random(uint8_t *out, size_t n);
bool sha256(const uint8_t *data, size_t n, uint8_t out[32]);
bool hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *data, size_t n,
                uint8_t out[32]);
bool hmacSha256Verify(const uint8_t *key, size_t keyLen, const uint8_t *data,
                      size_t n, const uint8_t *mac, size_t macLen);
bool constantTimeEqual(const uint8_t *a, const uint8_t *b, size_t n);

// Imports a raw AES-128 key for AES-GCM with a 16-byte tag.
bool importAesGcmKey(const uint8_t key[16], psa_key_id_t &id);
void destroyKey(psa_key_id_t &id);

} // namespace rl::crypto
