#include "device.h"

#include "control/events.h"

namespace rl {

Device::Device() : dispatcher_(lock_, flaws_, mode_) {
  lock_.onChange([this](LockState s, LockReason why) {
    JsonDocument ev = events::make("lock");
    ev["state"] = lockStateName(s);
    ev["reason"] = why == LockReason::kApp ? "app" : "control";
    events::emit(ev);
    // Deferred so a command's response always precedes the EVENT it causes.
    eventPending_ = true;
    pendingReason_ = why;
  });
}

void Device::begin() {
  rebuildChannel();
  pipe_.begin(this);
  pipe_.setAdvertisedMode(mode_);
}

void Device::loop() {
  pipe_.poll();
  flushEvents();
}

const char *Device::sessionState() const {
  if (!connected()) return "none";
  return channel_ && channel_->established() ? "established" : "handshake";
}

void Device::rebuildChannel() { channel_ = makeChannel(mode_, lock_.psk(), flaws_); }

void Device::configure(SecurityMode mode, const Flaws &flaws) {
  mode_ = mode;
  flaws_ = flaws;
  pipe_.disconnect(); // new settings apply to the next connection
  rebuildChannel();
  pipe_.setAdvertisedMode(mode_);
}

void Device::setPsk(const Bytes &psk) {
  lock_.setPsk(psk);
  pipe_.disconnect();
  rebuildChannel();
}

void Device::onConnect(const std::string &peer) {
  peer_ = peer;
  channel_->reset();
  dispatcher_.reset();
  sessionReported_ = false;
  eventPending_ = false;

  JsonDocument ev = events::make("connect");
  ev["peer"] = peer;
  ev["security"] = modeName(mode_);
  events::emit(ev);
}

void Device::onDisconnect(int reason) {
  JsonDocument ev = events::make("disconnect");
  ev["peer"] = peer_;
  ev["reason"] = reason;
  events::emit(ev);
  peer_.clear();
  channel_->reset();
  dispatcher_.reset();
}

void Device::onLinkError(const char *what) {
  JsonDocument ev = events::make("link_error");
  ev["what"] = what;
  events::emit(ev);
}

void Device::onGapEvent(const char *what, int code) {
  JsonDocument ev = events::make("gap");
  ev["what"] = what;
  ev["code"] = code;
  events::emit(ev);
}

void Device::sendRecord(const Bytes &record) {
  JsonDocument ev = events::make("rec");
  ev["dir"] = "tx";
  ev["hex"] = toHex(record);
  events::emit(ev);
  pipe_.send(record);
}

void Device::sendApp(const Message &msg) {
  Bytes raw = encode(msg);
  JsonDocument ev = events::make("app");
  ev["dir"] = "tx";
  ev["type"] = msgTypeName(msg.type);
  ev["seq"] = msg.seq;
  if ((msg.type & kResponseBit) && msg.type != kEvent && !msg.payload.empty())
    ev["status"] = statusName(static_cast<Status>(msg.payload[0]));
  ev["hex"] = toHex(raw);
  events::emit(ev);

  Bytes record;
  if (channel_->seal(raw, record)) sendRecord(record);
}

void Device::onMessage(const Bytes &record) {
  JsonDocument rx = events::make("rec");
  rx["dir"] = "rx";
  rx["hex"] = toHex(record);
  events::emit(rx);

  RecvResult r = channel_->onRecord(record);
  for (const Bytes &reply : r.reply) sendRecord(reply);

  if (r.kind == RecvResult::Kind::kFatal) {
    JsonDocument ev = events::make("session");
    ev["state"] = "failed";
    ev["alert"] = alertName(r.alert);
    events::emit(ev);
    pipe_.disconnect();
    return;
  }

  if (!sessionReported_ && channel_->established()) {
    sessionReported_ = true;
    JsonDocument ev = events::make("session");
    ev["state"] = "established";
    ev["security"] = modeName(mode_);
    events::emit(ev);
  }

  if (r.kind != RecvResult::Kind::kAppData) return;

  Message req, resp;
  if (!decode(r.app, req)) {
    JsonDocument ev = events::make("app");
    ev["dir"] = "rx";
    ev["type"] = "MALFORMED";
    ev["hex"] = toHex(r.app);
    events::emit(ev);
    return;
  }
  JsonDocument ev = events::make("app");
  ev["dir"] = "rx";
  ev["type"] = msgTypeName(req.type);
  ev["seq"] = req.seq;
  ev["hex"] = toHex(r.app);
  events::emit(ev);

  if (dispatcher_.handle(req, resp)) sendApp(resp);
}

void Device::flushEvents() {
  if (!eventPending_) return;
  eventPending_ = false;
  if (connected() && channel_->established())
    sendApp(dispatcher_.event(lock_.state(), pendingReason_));
}

} // namespace rl
