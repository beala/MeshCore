// Two real companions (examples/companion_radio) on a PC, joined through the radio mock
// (test/companion_mocks): the harness the check_companion_*.cpp programs share. Each node has its own
// flash and its own app link; air() carries what one sent to the other.
#pragma once

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

#include <RNG.h>   // first: MeshCore.h #defines SEED_SIZE, which RNG.h uses as a name
#include <target.h>
#include "MyMesh.h"
#include "DataStore.h"

static uint32_t g_rng_x = 3;
RNGClass::RNGClass() { }
RNGClass::~RNGClass() { }
void RNGClass::rand(uint8_t* data, size_t len) {
  for (size_t i = 0; i < len; i++) data[i] = (uint8_t) ((g_rng_x = g_rng_x * 1103515245u + 12345u) >> 16);
}
RNGClass RNG;

class DetRNG : public mesh::RNG {
  uint32_t _x;
public:
  explicit DetRNG(uint32_t seed) : _x(seed) { }
  void random(uint8_t* dest, size_t len) override {
    for (size_t i = 0; i < len; i++) dest[i] = (uint8_t) ((_x = _x * 1103515245u + 12345u) >> 16);
  }
};

static uint32_t g_ident = 0;
mesh::LocalIdentity radio_new_identity() {   // a different key for each companion
  DetRNG rng(1000 + 77 * (++g_ident));
  return mesh::LocalIdentity(&rng);
}

class Link : public BaseSerialInterface {
public:
  std::deque<std::vector<uint8_t>> in;
  std::vector<std::vector<uint8_t>> out;
  void enable() override { }
  void disable() override { }
  bool isEnabled() const override { return true; }
  bool isConnected() const override { return true; }
  bool isWriteBusy() const override { return false; }
  size_t writeFrame(const uint8_t src[], size_t len) override {
    out.emplace_back(src, src + len);
    return len;
  }
  size_t checkRecvFrame(uint8_t dest[]) override {
    if (in.empty()) return 0;
    std::vector<uint8_t> f = in.front();
    in.pop_front();
    memcpy(dest, f.data(), f.size());
    return f.size();
  }
};

// MyMesh allocates its clock and packet pool and never frees them (a radio never destroys it)
class HostMesh : public MyMesh {
public:
  using MyMesh::MyMesh;
  ~HostMesh() { delete static_cast<StaticPoolPacketManager*>(_mgr); delete static_cast<ArduinoMillis*>(_ms); }
};

struct Node {
  fs::FS fs;
  Link link;
  DetRNG rng;
  SimpleMeshTables tables;
  DataStore store;
  HostMesh mesh;
  explicit Node(uint32_t seed) : rng(seed), store(fs, rtc_clock), mesh(radio_driver, rng, rtc_clock, tables, store) { }
  void start() {
    store.begin();
    mesh.begin();
    mesh.startInterface(link);
    frame({ 22, 3 });                                     // DEVICE_QUERY: the app speaks version 3
    frame({ 1, 3, 0, 0, 0, 0, 0, 0, 't', 'e', 's', 't' });   // APP_START
  }
  void run(int n = 40) {
    for (int k = 0; k < n; k++) {
      g_mock_millis += 50;
      mesh.loop();
    }
  }
  void frame(std::vector<uint8_t> f) {
    link.in.push_back(f);
    run(4);
  }
  std::string cli(const std::string& text) {
    std::vector<uint8_t> f = { 66 };
    f.insert(f.end(), text.begin(), text.end());
    link.out.clear();
    frame(f);
    for (auto& o : link.out) if (!o.empty() && o[0] == 29) return std::string(o.begin() + 1, o.end());
    return "(no reply)";
  }
  // every message waiting for the app: "c:<text>" for a channel message, "d:<text>" for a direct one
  std::vector<std::string> sync() {
    std::vector<std::string> got;
    for (int k = 0; k < 40; k++) {
      link.out.clear();
      frame({ 10 });
      const std::vector<uint8_t>* r = nullptr;
      for (auto& o : link.out) if (!o.empty() && (o[0] == 10 || o[0] == 16 || o[0] == 17 || o[0] == 7 || o[0] == 8)) r = &o;
      if (r == nullptr || (*r)[0] == 10) break;
      const std::vector<uint8_t>& m = *r;
      if (m[0] == 17) got.push_back("c:" + std::string(m.begin() + 11, m.end()));
      else if (m[0] == 16) got.push_back("d:" + std::string(m.begin() + 16, m.end()));
      else got.push_back("?");
    }
    return got;
  }
  bool pushed(uint8_t code) const {
    for (auto& o : link.out) if (!o.empty() && o[0] == code) return true;
    return false;
  }
  std::string keyHex(int n) const {
    char h[65];
    for (int i = 0; i < n; i++) snprintf(&h[i * 2], 3, "%02x", mesh.self_id.pub_key[i]);
    return std::string(h, n * 2);
  }
};

// an advert from a node, a few seconds after the last (an advert stamped the same is a replay)
static void advert(Node& n) {
  rtc_clock.setCurrentTime(rtc_clock.getCurrentTime() + 10);
  n.frame({ 7, 1 });
}

// the air: what one sent, the other hears
static void air(Node& from, Node& to) {
  from.run();
  std::vector<std::vector<uint8_t>> pkts = radio_driver.sent;
  radio_driver.sent.clear();
  for (auto& p : pkts) radio_driver.rx.push_back(p);
  to.link.out.clear();
  to.run();
}

static uint32_t g_ts = 1700000100;
static std::vector<uint8_t> channelMsg(const std::string& text) {
  std::vector<uint8_t> f = { 3, 0, 0 };   // send channel text, plain, channel 0 (Public)
  uint32_t ts = g_ts++;
  f.insert(f.end(), (uint8_t*) &ts, (uint8_t*) &ts + 4);
  f.insert(f.end(), text.begin(), text.end());
  return f;
}
static std::vector<uint8_t> directMsg(const Node& to, const std::string& text) {
  std::vector<uint8_t> f = { 2, 0, 0 };   // send text, plain, attempt 0
  uint32_t ts = g_ts++;
  f.insert(f.end(), (uint8_t*) &ts, (uint8_t*) &ts + 4);
  f.insert(f.end(), to.mesh.self_id.pub_key, to.mesh.self_id.pub_key + 6);
  f.insert(f.end(), text.begin(), text.end());
  return f;
}

static int g_fail = 0;
static void check(bool ok, const char* what, const std::string& detail = "") {
  printf("%s  %s%s%s\n", ok ? "ok  " : "FAIL", what, detail.empty() ? "" : ": ", detail.c_str());
  if (!ok) g_fail++;
}
static bool has(const std::vector<std::string>& v, const std::string& s) {
  for (auto& x : v) if (x.find(s) != std::string::npos) return true;
  return false;
}
static bool starts(const std::string& s, const std::string& p) { return s.compare(0, p.size(), p) == 0; }

// a packet the receiver sent back: an ack, or a path return carrying one
static bool sentAck() {
  for (auto& p : radio_driver.sent) {
    if (p.empty()) continue;
    int type = (p[0] >> 2) & 0x0F;
    if (type == 0x03 || type == 0x08) return true;
  }
  return false;
}
