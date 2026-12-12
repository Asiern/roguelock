#include "secure_channel.h"

#include <cstring>

namespace rl {
namespace {

constexpr uint8_t kAlert = 0x15;
constexpr uint8_t kHandshake = 0x16;
constexpr uint8_t kData = 0x17;

void wipe(void *data, size_t size) {
  volatile uint8_t *p = static_cast<volatile uint8_t *>(data);
  while (size--) *p++ = 0;
}

bool validOutput(const ByteBuffer &buffer, size_t needed) {
  return buffer.data && buffer.capacity >= needed;
}

void nonceFor(uint32_t counter, uint8_t nonce[12]) {
  std::memset(nonce, 0, 8);
  nonce[8] = counter >> 24;
  nonce[9] = counter >> 16;
  nonce[10] = counter >> 8;
  nonce[11] = counter;
}

bool importKey(psa_key_type_t type, psa_algorithm_t algorithm,
               psa_key_usage_t usage, const uint8_t *data, size_t size,
               psa_key_id_t &key) {
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, type);
  psa_set_key_bits(&attributes, size * 8);
  psa_set_key_usage_flags(&attributes, usage);
  psa_set_key_algorithm(&attributes, algorithm);
  const psa_status_t status = psa_import_key(&attributes, data, size, &key);
  psa_reset_key_attributes(&attributes);
  return status == PSA_SUCCESS;
}

bool hmac(const uint8_t *key, size_t keySize, const uint8_t *data,
          size_t dataSize, uint8_t output[32]) {
  psa_key_id_t id = PSA_KEY_ID_NULL;
  if (!importKey(PSA_KEY_TYPE_HMAC, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                 PSA_KEY_USAGE_SIGN_MESSAGE, key, keySize, id)) return false;
  size_t length = 0;
  psa_status_t result = psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                                        data, dataSize, output, 32, &length);
  psa_destroy_key(id);
  return result == PSA_SUCCESS && length == 32;
}

bool verifyHmac(const uint8_t *key, size_t keySize, const uint8_t *data,
                size_t dataSize, const uint8_t *mac, size_t macSize) {
  psa_key_id_t id = PSA_KEY_ID_NULL;
  if (!importKey(PSA_KEY_TYPE_HMAC, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                 PSA_KEY_USAGE_VERIFY_MESSAGE, key, keySize, id)) return false;
  psa_status_t result = psa_mac_verify(id, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                                      data, dataSize, mac, macSize);
  psa_destroy_key(id);
  return result == PSA_SUCCESS;
}

bool ecdh(const uint8_t *peer, uint8_t own[65], uint8_t shared[32]) {
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attributes, 256);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
  psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
  psa_key_id_t key = PSA_KEY_ID_NULL;
  psa_status_t status = psa_generate_key(&attributes, &key);
  psa_reset_key_attributes(&attributes);
  if (status != PSA_SUCCESS) return false;
  size_t length = 0;
  bool ok = psa_export_public_key(key, own, 65, &length) == PSA_SUCCESS && length == 65;
  if (ok) {
    ok = psa_raw_key_agreement(PSA_ALG_ECDH, key, peer, 65, shared, 32, &length) ==
             PSA_SUCCESS && length == 32;
  }
  psa_destroy_key(key);
  return ok;
}

bool derive(ByteView psk, const uint8_t shared[32], const uint8_t hash[32],
            uint8_t output[96]) {
  static const char label[] = "roguelock/v1 aead";
  uint8_t info[sizeof(label) - 1 + 32];
  std::memcpy(info, label, sizeof(label) - 1);
  std::memcpy(info + sizeof(label) - 1, hash, 32);
  psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
  bool ok = psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256)) == PSA_SUCCESS &&
            psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT,
                                           psk.data, psk.size) == PSA_SUCCESS &&
            psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                           shared, 32) == PSA_SUCCESS &&
            psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO,
                                           info, sizeof(info)) == PSA_SUCCESS &&
            psa_key_derivation_output_bytes(&op, output, 96) == PSA_SUCCESS;
  psa_key_derivation_abort(&op);
  return ok;
}
} // namespace

SecureChannel::~SecureChannel() {
  reset();
  wipe(psk_, sizeof(psk_));
}

bool SecureChannel::configure(SecurityMode mode, ByteView psk, const Flaws &flaws) {
  if (!psk.data || psk.size < 16 || psk.size > sizeof(psk_) ||
      (mode != SecurityMode::kPlaintext && mode != SecurityMode::kAead &&
       mode != SecurityMode::kDtls)) return false;
  reset();
  wipe(psk_, sizeof(psk_));
  std::memcpy(psk_, psk.data, psk.size);
  pskSize_ = psk.size;
  mode_ = mode;
  flaws_ = flaws;
  return true;
}

void SecureChannel::reset() {
  if (receiveKey_ != PSA_KEY_ID_NULL) psa_destroy_key(receiveKey_);
  if (sendKey_ != PSA_KEY_ID_NULL) psa_destroy_key(sendKey_);
  receiveKey_ = PSA_KEY_ID_NULL;
  sendKey_ = PSA_KEY_ID_NULL;
  wipe(transcriptHash_, sizeof(transcriptHash_));
  wipe(finishedKey_, sizeof(finishedKey_));
  sendCounter_ = lastCounter_ = 0;
  received_ = false;
  state_ = State::kAwaitHello;
}

bool SecureChannel::established() const {
  return (mode_ == SecurityMode::kPlaintext && state_ != State::kFailed) ||
         state_ == State::kEstablished;
}

RecordResult SecureChannel::fail(Alert alert, ByteBuffer &reply) {
  reset();
  state_ = State::kFailed;
  reply.size = 0;
  if (validOutput(reply, 2)) {
    reply.data[0] = kAlert;
    reply.data[1] = static_cast<uint8_t>(alert);
    reply.size = 2;
  }
  return {RecordResult::Kind::kFatal, alert};
}

RecordResult SecureChannel::onRecord(ByteView record, ByteBuffer &reply,
                                     ByteBuffer &application) {
  reply.size = application.size = 0;
  if (mode_ == SecurityMode::kDtls) return fail(Alert::kUnsupportedMode, reply);
  if (!record.data || !record.size || record.size > kMaxMessage || state_ == State::kFailed)
    return fail(Alert::kUnexpectedMessage, reply);
  if (mode_ == SecurityMode::kPlaintext) {
    if (record.data[0] != kData)
      return fail(record.data[0] == kHandshake ? Alert::kUnsupportedMode
                                                : Alert::kUnexpectedMessage, reply);
    const size_t size = record.size - 1;
    if (!validOutput(application, size)) return fail(Alert::kInternalError, reply);
    if (size) std::memmove(application.data, record.data + 1, size);
    application.size = size;
    return {RecordResult::Kind::kApplication, Alert::kNone};
  }
  if (record.data[0] == kHandshake) {
    if (record.size < 2) return fail(Alert::kHandshakeFailure, reply);
    if (record.data[1] == 1 && state_ == State::kAwaitHello)
      return clientHello(record, reply);
    if (record.data[1] == 3 && state_ == State::kAwaitFinished)
      return clientFinished(record, reply);
    return fail(Alert::kUnexpectedMessage, reply);
  }
  if (record.data[0] == kData && state_ == State::kEstablished)
    return open(record, application, reply);
  return fail(Alert::kUnexpectedMessage, reply);
}

RecordResult SecureChannel::clientHello(ByteView record, ByteBuffer &reply) {
  if (record.size != 84 || record.data[2] != 1)
    return fail(Alert::kHandshakeFailure, reply);
  if (!validOutput(reply, 115)) return fail(Alert::kInternalError, reply);
  uint8_t own[65]{}, random[16]{}, shared[32]{}, keys[96]{}, mac[32]{};
  uint8_t transcript[84 + 65 + 16];
  size_t length = 0;
  bool ok = ecdh(record.data + 3, own, shared) &&
            psa_generate_random(random, sizeof(random)) == PSA_SUCCESS;
  if (ok) {
    std::memcpy(transcript, record.data, 84);
    std::memcpy(transcript + 84, own, 65);
    std::memcpy(transcript + 149, random, 16);
    ok = psa_hash_compute(PSA_ALG_SHA_256, transcript, sizeof(transcript),
                          transcriptHash_, 32, &length) == PSA_SUCCESS && length == 32 &&
         derive({psk_, pskSize_}, shared, transcriptHash_, keys);
  }
  if (ok) {
    ok = importKey(PSA_KEY_TYPE_AES, PSA_ALG_GCM, PSA_KEY_USAGE_DECRYPT,
                   keys, 16, receiveKey_) &&
         importKey(PSA_KEY_TYPE_AES, PSA_ALG_GCM, PSA_KEY_USAGE_ENCRYPT,
                   keys + 16, 16, sendKey_) &&
         hmac(keys + 64, 32, transcriptHash_, 32, mac);
  }
  if (ok) std::memcpy(finishedKey_, keys + 32, 32);
  wipe(shared, sizeof(shared));
  wipe(keys, sizeof(keys));
  if (!ok) return fail(Alert::kHandshakeFailure, reply);
  reply.data[0] = kHandshake;
  reply.data[1] = 2;
  std::memcpy(reply.data + 2, own, 65);
  std::memcpy(reply.data + 67, random, 16);
  std::memcpy(reply.data + 83, mac, 32);
  reply.size = 115;
  state_ = State::kAwaitFinished;
  return {RecordResult::Kind::kNone, Alert::kNone};
}

RecordResult SecureChannel::clientFinished(ByteView record, ByteBuffer &reply) {
  if (record.size != 34 ||
      !verifyHmac(finishedKey_, 32, transcriptHash_, 32, record.data + 2, 32))
    return fail(Alert::kHandshakeFailure, reply);
  wipe(finishedKey_, sizeof(finishedKey_));
  state_ = State::kEstablished;
  return {RecordResult::Kind::kNone, Alert::kNone};
}

RecordResult SecureChannel::open(ByteView record, ByteBuffer &application,
                                 ByteBuffer &reply) {
  if (record.size < 21) return fail(Alert::kDecryptError, reply);
  uint32_t counter = static_cast<uint32_t>(record.data[1]) << 24 |
                     static_cast<uint32_t>(record.data[2]) << 16 |
                     static_cast<uint32_t>(record.data[3]) << 8 | record.data[4];
  if (received_ && counter <= lastCounter_ && !flaws_.noCounterCheck)
    return fail(Alert::kReplay, reply);
  if (!validOutput(application, record.size - 21)) return fail(Alert::kInternalError, reply);
  uint8_t nonce[12];
  nonceFor(counter, nonce);
  size_t length = 0;
  psa_status_t status = psa_aead_decrypt(receiveKey_, PSA_ALG_GCM, nonce, sizeof(nonce),
                                        record.data, 5, record.data + 5, record.size - 5,
                                        application.data, application.capacity, &length);
  if (status != PSA_SUCCESS) {
    wipe(application.data, application.capacity);
    return fail(Alert::kDecryptError, reply);
  }
  application.size = length;
  if (!received_ || counter > lastCounter_) lastCounter_ = counter;
  received_ = true;
  return {RecordResult::Kind::kApplication, Alert::kNone};
}

bool SecureChannel::seal(ByteView application, ByteBuffer &record) {
  record.size = 0;
  if ((application.size && !application.data) || !established()) return false;
  if (mode_ == SecurityMode::kPlaintext) {
    if (application.size > kMaxMessage - 1) return false;
    if (!validOutput(record, application.size + 1)) return false;
    if (application.size) std::memmove(record.data + 1, application.data, application.size);
    record.data[0] = kData;
    record.size = application.size + 1;
    return true;
  }
  if (mode_ != SecurityMode::kAead || sendCounter_ == UINT32_MAX ||
      application.size > kMaxMessage - 21 || !validOutput(record, application.size + 21))
    return false;
  const uint32_t counter = sendCounter_++;
  record.data[0] = kData;
  record.data[1] = counter >> 24;
  record.data[2] = counter >> 16;
  record.data[3] = counter >> 8;
  record.data[4] = counter;
  uint8_t nonce[12];
  nonceFor(counter, nonce);
  size_t length = 0;
  if (psa_aead_encrypt(sendKey_, PSA_ALG_GCM, nonce, sizeof(nonce),
                       record.data, 5, application.data, application.size,
                       record.data + 5, record.capacity - 5, &length) != PSA_SUCCESS)
    return false;
  record.size = 5 + length;
  return true;
}

} // namespace rl
