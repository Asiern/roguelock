#include "security/plaintext_channel.h"

namespace rl {

RecvResult PlaintextChannel::onRecord(const Bytes &record) {
  RecvResult r;
  if (record.empty() || record[0] != kRecordData) {
    r.kind = RecvResult::Kind::kFatal;
    r.alert = (!record.empty() && record[0] == kRecordHandshake)
                  ? Alert::kUnsupportedMode
                  : Alert::kUnexpectedMessage;
    r.reply.push_back(alertRecord(r.alert));
    return r;
  }
  r.kind = RecvResult::Kind::kAppData;
  r.app.assign(record.begin() + 1, record.end());
  return r;
}

bool PlaintextChannel::seal(const Bytes &app, Bytes &record) {
  record.clear();
  record.reserve(app.size() + 1);
  record.push_back(kRecordData);
  append(record, app.data(), app.size());
  return true;
}

} // namespace rl
