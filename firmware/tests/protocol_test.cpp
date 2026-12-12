#include <cassert>
#include <cstring>

#include "fragmenter.h"
#include "lock.h"
#include "messages.h"

static void onLockChanged(rl::LockState state, rl::LockReason reason, void *context) {
  assert(state == rl::LockState::kUnlocked);
  assert(reason == rl::LockReason::kApp);
  ++*static_cast<int *>(context);
}

int main() {
  uint8_t bytes[32] = {0xaa, 0xbb};
  rl::Message original{1, 0x10, 0x1234, {bytes, 2}};
  rl::ByteBuffer output{bytes, 0, sizeof(bytes)};
  assert(rl::encodeMessage(original, output));
  const uint8_t expected[] = {1, 0x10, 0x12, 0x34, 0, 2, 0xaa, 0xbb};
  assert(output.size == sizeof(expected));
  assert(std::memcmp(bytes, expected, sizeof(expected)) == 0);

  rl::Message decoded{};
  assert(rl::decodeMessage({bytes, output.size}, decoded));
  assert(decoded.sequence == 0x1234 && decoded.payload.size == 2);
  assert(!rl::decodeMessage({bytes, output.size - 1}, decoded));
  rl::ByteBuffer tooSmall{bytes, 0, 7};
  assert(!rl::encodeMessage(decoded, tooSmall));

  rl::Fragmenter reassembler;
  rl::ByteView record{};
  const char *error = nullptr;
  const uint8_t start[] = {0x80, 1, 2};
  const uint8_t end[] = {0x41, 3};
  assert(reassembler.feed({start, sizeof(start)}, record, error) ==
         rl::Fragmenter::Result::kIncomplete);
  assert(reassembler.feed({end, sizeof(end)}, record, error) ==
         rl::Fragmenter::Result::kComplete);
  const uint8_t expectedRecord[] = {1, 2, 3};
  assert(record.size == sizeof(expectedRecord));
  assert(std::memcmp(record.data, expectedRecord, sizeof(expectedRecord)) == 0);
  uint8_t fragmentBytes[23]{};
  rl::ByteBuffer fragment{fragmentBytes, 0, sizeof(fragmentBytes)};
  size_t next = 0;
  assert(rl::encodeFragment(record, 6, 0, 0, fragment, next));
  assert(next == 2 && fragment.size == 3 && fragment.data[0] == 0x80);
  assert(rl::encodeFragment(record, 6, next, 1, fragment, next));
  assert(next == 3 && fragment.size == 2 && fragment.data[0] == 0x41);
  assert(!rl::encodeFragment(record, 4, 0, 0, fragment, next));
  assert(reassembler.feed({end, sizeof(end)}, record, error) ==
         rl::Fragmenter::Result::kError);
  assert(error != nullptr);
  const uint8_t badStart[] = {0x81};
  assert(reassembler.feed({badStart, sizeof(badStart)}, record, error) ==
         rl::Fragmenter::Result::kError);
  uint8_t oversized[rl::kMaxMessage + 2]{};
  oversized[0] = 0xc0;
  assert(reassembler.feed({oversized, sizeof(oversized)}, record, error) ==
         rl::Fragmenter::Result::kError);

  rl::Lock lock;
  assert(lock.state() == rl::LockState::kLocked && lock.userCount() == 1);
  assert(lock.psk().size == 32 && lock.psk().data[0] == 0 && lock.psk().data[31] == 31);
  rl::ByteView key{};
  assert(lock.userKey(1, key) && key.size == 32 && key.data[0] == 0x20);
  assert(!lock.setUser(2, {bytes, 15}));
  assert(!lock.userKey(2, key));
  assert(lock.setUser(2, {bytes, 16}));
  assert(lock.userKey(2, key) && key.size == 16);
  int changes = 0;
  lock.onChange(onLockChanged, &changes);
  lock.setState(rl::LockState::kUnlocked, rl::LockReason::kApp);
  lock.setState(rl::LockState::kUnlocked, rl::LockReason::kApp);
  assert(changes == 1);
  lock.clearUsers();
  assert(lock.userCount() == 0);
}
