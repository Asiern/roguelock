#include "dispatcher.h"

#include <cerrno>
#include <cstring>
#include <psa/crypto.h>
#include <zephyr/kernel.h>

namespace rl {
namespace {

bool verifyProof(ByteView key, const uint8_t *input, size_t inputSize,
                 const uint8_t *proof) {
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&attributes, key.size * 8);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_MESSAGE);
  psa_set_key_algorithm(&attributes, PSA_ALG_HMAC(PSA_ALG_SHA_256));
  psa_key_id_t id = PSA_KEY_ID_NULL;
  psa_status_t status = psa_import_key(&attributes, key.data, key.size, &id);
  psa_reset_key_attributes(&attributes);
  if (status != PSA_SUCCESS) return false;
  status = psa_mac_verify(id, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                          input, inputSize, proof, 32);
  psa_destroy_key(id);
  return status == PSA_SUCCESS;
}

} // namespace

void Dispatcher::reset() {
  std::memset(challenge_, 0, sizeof(challenge_));
  challengeValid_ = false;
  challengeAt_ = 0;
}

Status Dispatcher::actuate(const Message &request, LockState target) {
  if (request.payload.size != 34 || !request.payload.data) return Status::kBadRequest;
  const uint8_t *input = request.payload.data;
  const uint16_t user = static_cast<uint16_t>((input[0] << 8) | input[1]);
  if (!flaws_.skipAuth) {
    if (!challengeValid_ ||
        (!flaws_.reuseChallenge && k_uptime_get() - challengeAt_ > kChallengeTtlMs))
      return Status::kBadChallenge;

    uint8_t signedData[21];
    std::memcpy(signedData, challenge_, 16);
    signedData[16] = request.type;
    signedData[17] = request.sequence >> 8;
    signedData[18] = request.sequence;
    signedData[19] = input[0];
    signedData[20] = input[1];
    if (!flaws_.reuseChallenge) reset();

    ByteView key{};
    if (!lock_.userKey(user, key) || !verifyProof(key, signedData, sizeof(signedData), input + 2))
      return Status::kDenied;
  }
  lock_.setState(target, LockReason::kApp);
  return Status::kOk;
}

int Dispatcher::dispatch(const Message &request, Message &response) {
  if (request.payload.size && !request.payload.data) return -EINVAL;
  size_t size = 1;
  Status status = Status::kOk;
  if (request.version != kProtocolVersion) {
    status = Status::kUnsupported;
  } else {
    switch (static_cast<MessageType>(request.type)) {
    case MessageType::kGetInfo: {
      static const char model[] = "RogueLock-nRF52840";
      response_[size++] = kProtocolVersion;
      std::memcpy(response_ + size, kFwVersion, sizeof(kFwVersion));
      size += sizeof(kFwVersion);
      response_[size++] = kImplementedModes;
      response_[size++] = static_cast<uint8_t>(mode_);
      response_[size++] = static_cast<uint8_t>(lock_.state());
      response_[size++] = sizeof(model) - 1;
      std::memcpy(response_ + size, model, sizeof(model) - 1);
      size += sizeof(model) - 1;
      break;
    }
    case MessageType::kGetChallenge:
      if (psa_generate_random(challenge_, sizeof(challenge_)) != PSA_SUCCESS) {
        reset();
        status = Status::kInternalError;
      } else {
        challengeValid_ = true;
        challengeAt_ = k_uptime_get();
        std::memcpy(response_ + size, challenge_, sizeof(challenge_));
        size += sizeof(challenge_);
      }
      break;
    case MessageType::kUnlock:
    case MessageType::kLock:
      status = actuate(request, request.type == static_cast<uint8_t>(MessageType::kUnlock)
                                    ? LockState::kUnlocked : LockState::kLocked);
      response_[size++] = static_cast<uint8_t>(lock_.state());
      break;
    case MessageType::kGetStatus:
      response_[size++] = static_cast<uint8_t>(lock_.state());
      break;
    default:
      status = Status::kUnsupported;
      break;
    }
  }
  response_[0] = static_cast<uint8_t>(status);
  response = {kProtocolVersion, static_cast<uint8_t>(request.type | kResponseBit),
              request.sequence, {response_, size}};
  return 0;
}

} // namespace rl
