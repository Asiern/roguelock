#include "dispatcher.h"

#include <cassert>
#include <cstring>
#include <psa/crypto.h>

int64_t test_uptime_ms = 0;

static void sign(uint8_t payload[34], const uint8_t challenge[16], uint8_t type,
                 uint16_t sequence) {
  uint8_t input[21];
  std::memcpy(input, challenge, 16);
  input[16] = type;
  input[17] = sequence >> 8;
  input[18] = sequence;
  input[19] = 0;
  input[20] = 1;
  payload[0] = 0;
  payload[1] = 1;
  uint8_t key[32];
  for (size_t i = 0; i < sizeof(key); ++i) key[i] = 0x20 + i;
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&attributes, 256);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&attributes, PSA_ALG_HMAC(PSA_ALG_SHA_256));
  psa_key_id_t id = PSA_KEY_ID_NULL;
  assert(psa_import_key(&attributes, key, sizeof(key), &id) == PSA_SUCCESS);
  size_t size = 0;
  assert(psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), input, sizeof(input),
                         payload + 2, 32, &size) == PSA_SUCCESS && size == 32);
  assert(psa_destroy_key(id) == PSA_SUCCESS);
}

int main() {
  assert(psa_crypto_init() == PSA_SUCCESS);
  rl::Lock lock;
  rl::Flaws flaws{};
  rl::SecurityMode mode = rl::SecurityMode::kAead;
  rl::Dispatcher dispatcher(lock, flaws, mode);
  rl::Message response{};
  rl::Message info{1, 0x01, 42, {nullptr, 0}};
  assert(dispatcher.dispatch(info, response) == 0);
  assert(response.type == 0x41 && response.sequence == 42);
  assert(response.payload.data[0] == 0 && response.payload.data[5] == 3);

  uint8_t payload[34]{};
  rl::Message unlock{1, 0x10, 43, {payload, sizeof(payload)}};
  assert(dispatcher.dispatch(unlock, response) == 0);
  assert(response.payload.data[0] == static_cast<uint8_t>(rl::Status::kBadChallenge));

  rl::Message getChallenge{1, 0x02, 44, {nullptr, 0}};
  assert(dispatcher.dispatch(getChallenge, response) == 0);
  assert(response.payload.size == 17 && response.payload.data[0] == 0);
  uint8_t challenge[16];
  std::memcpy(challenge, response.payload.data + 1, 16);
  sign(payload, challenge, unlock.type, unlock.sequence);
  payload[33] ^= 1;
  assert(dispatcher.dispatch(unlock, response) == 0);
  assert(response.payload.data[0] == static_cast<uint8_t>(rl::Status::kDenied));
  sign(payload, challenge, unlock.type, unlock.sequence);
  assert(dispatcher.dispatch(unlock, response) == 0);
  assert(response.payload.data[0] == static_cast<uint8_t>(rl::Status::kBadChallenge));

  assert(dispatcher.dispatch(getChallenge, response) == 0);
  std::memcpy(challenge, response.payload.data + 1, 16);
  sign(payload, challenge, unlock.type, unlock.sequence);
  assert(dispatcher.dispatch(unlock, response) == 0);
  assert(response.payload.data[0] == 0 && lock.state() == rl::LockState::kUnlocked);
  assert(dispatcher.dispatch(getChallenge, response) == 0);
  test_uptime_ms = rl::kChallengeTtlMs + 1;
  assert(dispatcher.dispatch(unlock, response) == 0);
  assert(response.payload.data[0] == static_cast<uint8_t>(rl::Status::kBadChallenge));
  flaws.skipAuth = true;
  assert(dispatcher.dispatch(unlock, response) == 0);
  assert(response.payload.data[0] == 0);
}
