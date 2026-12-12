#include "security/aead_channel.h"

#include <string.h>

#include "security/crypto.h"

namespace rl {

namespace {

constexpr uint8_t kHsClientHello = 0x01;
constexpr uint8_t kHsServerHello = 0x02;
constexpr uint8_t kHsClientFinished = 0x03;
constexpr uint8_t kSuiteP256HkdfAes128Gcm = 0x01;

constexpr size_t kPubLen = 65;
constexpr size_t kRandomLen = 16;
constexpr size_t kMacLen = 32;
constexpr size_t kTagLen = 16;
constexpr size_t kClientHelloLen = 3 + kPubLen + kRandomLen; // 84
constexpr size_t kClientFinishedLen = 2 + kMacLen;           // 34
constexpr size_t kDataHeaderLen = 1 + 4;                     // type | ctr

constexpr char kInfoLabel[] = "roguelock/v1 aead";

void wipe(void *p, size_t n) {
  volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
  while (n--) *v++ = 0;
}

void makeNonce(uint32_t ctr, uint8_t nonce[12]) {
  memset(nonce, 0, 8);
  nonce[8] = ctr >> 24;
  nonce[9] = ctr >> 16;
  nonce[10] = ctr >> 8;
  nonce[11] = ctr;
}

// Ephemeral ECDH on P-256. Returns false on any PSA failure.
bool ecdhe(const uint8_t peerPub[kPubLen], uint8_t ownPub[kPubLen], uint8_t shared[32]) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attr, 256);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
  psa_set_key_algorithm(&attr, PSA_ALG_ECDH);

  psa_key_id_t priv = PSA_KEY_ID_NULL;
  if (psa_generate_key(&attr, &priv) != PSA_SUCCESS) return false;

  size_t len = 0;
  bool ok = psa_export_public_key(priv, ownPub, kPubLen, &len) == PSA_SUCCESS &&
            len == kPubLen &&
            psa_raw_key_agreement(PSA_ALG_ECDH, priv, peerPub, kPubLen, shared, 32,
                                  &len) == PSA_SUCCESS &&
            len == 32;
  psa_destroy_key(priv);
  return ok;
}

// HKDF-SHA256(salt = psk, ikm = shared, info = label || th) -> 96 bytes.
bool deriveKeys(const Bytes &psk, const uint8_t shared[32], const uint8_t th[32],
                uint8_t okm[96]) {
  uint8_t info[sizeof(kInfoLabel) - 1 + 32];
  memcpy(info, kInfoLabel, sizeof(kInfoLabel) - 1);
  memcpy(info + sizeof(kInfoLabel) - 1, th, 32);

  psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
  bool ok =
      psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256)) == PSA_SUCCESS &&
      psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, psk.data(),
                                     psk.size()) == PSA_SUCCESS &&
      psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, shared,
                                     32) == PSA_SUCCESS &&
      psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, info,
                                     sizeof(info)) == PSA_SUCCESS &&
      psa_key_derivation_output_bytes(&op, okm, 96) == PSA_SUCCESS;
  psa_key_derivation_abort(&op);
  return ok;
}

} // namespace

void AeadChannel::reset() {
  crypto::destroyKey(rxKey_);
  crypto::destroyKey(txKey_);
  wipe(th_, sizeof(th_));
  wipe(finApp_, sizeof(finApp_));
  txCtr_ = 0;
  rxLast_ = 0;
  rxAny_ = false;
  state_ = State::kAwaitHello;
}

RecvResult AeadChannel::fail(Alert a) {
  reset();
  state_ = State::kFailed;
  RecvResult r;
  r.kind = RecvResult::Kind::kFatal;
  r.alert = a;
  r.reply.push_back(alertRecord(a));
  return r;
}

RecvResult AeadChannel::onRecord(const Bytes &record) {
  if (record.empty() || state_ == State::kFailed) return fail(Alert::kUnexpectedMessage);

  switch (record[0]) {
  case kRecordHandshake:
    if (record.size() < 2) return fail(Alert::kHandshakeFailure);
    if (record[1] == kHsClientHello && state_ == State::kAwaitHello)
      return onClientHello(record);
    if (record[1] == kHsClientFinished && state_ == State::kAwaitFinished)
      return onClientFinished(record);
    return fail(Alert::kUnexpectedMessage);
  case kRecordData:
    if (state_ != State::kEstablished) return fail(Alert::kUnexpectedMessage);
    return onData(record);
  default:
    return fail(Alert::kUnexpectedMessage);
  }
}

RecvResult AeadChannel::onClientHello(const Bytes &record) {
  if (record.size() != kClientHelloLen || record[2] != kSuiteP256HkdfAes128Gcm)
    return fail(Alert::kHandshakeFailure);
  const uint8_t *appPub = record.data() + 3;

  uint8_t lockPub[kPubLen], lockRandom[kRandomLen], shared[32], okm[96];
  if (!ecdhe(appPub, lockPub, shared) || !crypto::random(lockRandom, kRandomLen))
    return fail(Alert::kHandshakeFailure);

  // th = SHA-256(ClientHello record || lock_pub || lock_random)
  Bytes transcript(record);
  append(transcript, lockPub, kPubLen);
  append(transcript, lockRandom, kRandomLen);
  bool ok = crypto::sha256(transcript.data(), transcript.size(), th_) &&
            deriveKeys(psk_, shared, th_, okm);
  wipe(shared, sizeof(shared));

  // okm = k_a2l(16) | k_l2a(16) | fin_app(32) | fin_lock(32)
  uint8_t lockMac[kMacLen];
  ok = ok && crypto::importAesGcmKey(okm, rxKey_) &&
       crypto::importAesGcmKey(okm + 16, txKey_) &&
       crypto::hmacSha256(okm + 64, 32, th_, sizeof(th_), lockMac);
  memcpy(finApp_, okm + 32, 32);
  wipe(okm, sizeof(okm));
  if (!ok) return fail(Alert::kInternalError);

  RecvResult r;
  Bytes hello{kRecordHandshake, kHsServerHello};
  append(hello, lockPub, kPubLen);
  append(hello, lockRandom, kRandomLen);
  append(hello, lockMac, kMacLen);
  r.reply.push_back(std::move(hello));
  state_ = State::kAwaitFinished;
  return r;
}

RecvResult AeadChannel::onClientFinished(const Bytes &record) {
  if (record.size() != kClientFinishedLen ||
      !crypto::hmacSha256Verify(finApp_, sizeof(finApp_), th_, sizeof(th_),
                                record.data() + 2, kMacLen))
    return fail(Alert::kHandshakeFailure);
  wipe(finApp_, sizeof(finApp_));
  state_ = State::kEstablished;
  return RecvResult{};
}

RecvResult AeadChannel::onData(const Bytes &record) {
  if (record.size() < kDataHeaderLen + kTagLen) return fail(Alert::kDecryptError);
  const uint32_t ctr = getU32(record.data() + 1);

  if (rxAny_ && ctr <= rxLast_ && !flaws_.noCounterCheck) return fail(Alert::kReplay);

  uint8_t nonce[12];
  makeNonce(ctr, nonce);
  RecvResult r;
  r.app.resize(record.size() - kDataHeaderLen - kTagLen);
  size_t len = 0;
  psa_status_t st = psa_aead_decrypt(rxKey_, PSA_ALG_GCM, nonce, sizeof(nonce),
                                     record.data(), kDataHeaderLen,
                                     record.data() + kDataHeaderLen,
                                     record.size() - kDataHeaderLen, r.app.data(),
                                     r.app.size(), &len);
  if (st != PSA_SUCCESS) return fail(Alert::kDecryptError);

  r.app.resize(len);
  if (!rxAny_ || ctr > rxLast_) rxLast_ = ctr;
  rxAny_ = true;
  r.kind = RecvResult::Kind::kAppData;
  return r;
}

bool AeadChannel::seal(const Bytes &app, Bytes &record) {
  if (state_ != State::kEstablished || txCtr_ == UINT32_MAX) return false;
  const uint32_t ctr = txCtr_++;

  record.clear();
  record.push_back(kRecordData);
  putU32(record, ctr);
  record.resize(kDataHeaderLen + app.size() + kTagLen);

  uint8_t nonce[12];
  makeNonce(ctr, nonce);
  size_t len = 0;
  psa_status_t st = psa_aead_encrypt(txKey_, PSA_ALG_GCM, nonce, sizeof(nonce),
                                     record.data(), kDataHeaderLen, app.data(),
                                     app.size(), record.data() + kDataHeaderLen,
                                     record.size() - kDataHeaderLen, &len);
  if (st != PSA_SUCCESS) return false;
  record.resize(kDataHeaderLen + len);
  return true;
}

} // namespace rl
