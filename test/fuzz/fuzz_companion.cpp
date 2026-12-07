// libFuzzer: frames from the phone app into the real companion firmware (examples/companion_radio),
// the input whoever holds the BLE/USB link controls. Built on the PC with test/companion_mocks
// (board, radio, clock) ahead of test/cli_mocks (Arduino, in-memory filesystem), with real crypto.
// Each input starts a fresh companion on an empty filesystem with fixed seeds, so findings replay.
//
// Input: a series of items. A length byte L: 0 lets a second pass (the main loop runs); otherwise the
// next L bytes are one frame from the app, cut to MAX_FRAME_SIZE as the serial link does.
// After every frame and loop, the stored strings are checked for their terminators: an overrun that
// stays inside the MyMesh object is invisible to AddressSanitizer, so this catches it at the source.
//
// FUZZ_WRITE_SEEDS=<dir> writes a starting corpus (one valid frame per command) and exits.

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

namespace {

// the command codes (they're #defines inside MyMesh.cpp)
enum : uint8_t {
  CMD_APP_START = 1, CMD_SEND_TXT_MSG = 2, CMD_SEND_CHANNEL_TXT_MSG = 3, CMD_GET_CONTACTS = 4,
  CMD_GET_DEVICE_TIME = 5, CMD_SET_DEVICE_TIME = 6, CMD_SEND_SELF_ADVERT = 7, CMD_SET_ADVERT_NAME = 8,
  CMD_ADD_UPDATE_CONTACT = 9, CMD_SYNC_NEXT_MESSAGE = 10, CMD_SET_RADIO_PARAMS = 11, CMD_SET_RADIO_TX_POWER = 12,
  CMD_RESET_PATH = 13, CMD_SET_ADVERT_LATLON = 14, CMD_REMOVE_CONTACT = 15, CMD_SHARE_CONTACT = 16,
  CMD_EXPORT_CONTACT = 17, CMD_IMPORT_CONTACT = 18, CMD_GET_BATT_AND_STORAGE = 20,
  CMD_SET_TUNING_PARAMS = 21, CMD_DEVICE_QUERY = 22, CMD_EXPORT_PRIVATE_KEY = 23, CMD_IMPORT_PRIVATE_KEY = 24,
  CMD_SEND_RAW_DATA = 25, CMD_SEND_LOGIN = 26, CMD_SEND_STATUS_REQ = 27, CMD_HAS_CONNECTION = 28, CMD_LOGOUT = 29,
  CMD_GET_CONTACT_BY_KEY = 30, CMD_GET_CHANNEL = 31, CMD_SET_CHANNEL = 32, CMD_SIGN_START = 33, CMD_SIGN_DATA = 34,
  CMD_SIGN_FINISH = 35, CMD_SEND_TRACE_PATH = 36, CMD_SET_DEVICE_PIN = 37, CMD_SET_OTHER_PARAMS = 38,
  CMD_SEND_TELEMETRY_REQ = 39, CMD_GET_CUSTOM_VARS = 40, CMD_SET_CUSTOM_VAR = 41, CMD_GET_ADVERT_PATH = 42,
  CMD_GET_TUNING_PARAMS = 43, CMD_SEND_BINARY_REQ = 50, CMD_SEND_PATH_DISCOVERY_REQ = 52,
  CMD_SET_FLOOD_SCOPE_KEY = 54, CMD_SEND_CONTROL_DATA = 55, CMD_GET_STATS = 56, CMD_SEND_ANON_REQ = 57,
  CMD_SET_AUTOADD_CONFIG = 58, CMD_GET_AUTOADD_CONFIG = 59, CMD_GET_ALLOWED_REPEAT_FREQ = 60,
  CMD_SET_PATH_HASH_MODE = 61, CMD_SEND_CHANNEL_DATA = 62, CMD_SET_DEFAULT_FLOOD_SCOPE = 63,
  CMD_GET_DEFAULT_FLOOD_SCOPE = 64, CMD_SEND_RAW_PACKET = 65, CMD_RUN_CLI_COMMAND = 66,
};

class DetRNG : public mesh::RNG {
  uint32_t _x = 7;
public:
  void random(uint8_t* dest, size_t len) override {
    for (size_t i = 0; i < len; i++) dest[i] = (uint8_t) ((_x = _x * 1103515245u + 12345u) >> 16);
  }
};

// The phone link: hands the companion queued frames, checks what it writes back
class HostLink : public BaseSerialInterface {
public:
  std::deque<std::vector<uint8_t>> in;
  size_t frames_out = 0;
  void enable() override { }
  void disable() override { }
  bool isEnabled() const override { return true; }
  bool isConnected() const override { return true; }
  bool isWriteBusy() const override { return false; }
  size_t writeFrame(const uint8_t src[], size_t len) override {
    if (len > MAX_FRAME_SIZE) {   // the real links drop it: a reply the app never gets
      fprintf(stderr, "companion wrote a %d-byte frame (max %d), code %d\n", (int) len, MAX_FRAME_SIZE, len ? src[0] : -1);
      abort();
    }
    std::vector<uint8_t> copy(src, src + len);   // reads exactly len bytes: ASAN checks the source
    frames_out++;
    return len;
  }
  size_t checkRecvFrame(uint8_t dest[]) override {
    if (in.empty()) return 0;
    std::vector<uint8_t> f = in.front();
    in.pop_front();
    size_t n = f.size() < MAX_FRAME_SIZE ? f.size() : MAX_FRAME_SIZE;
    memcpy(dest, f.data(), n);
    memset(&dest[n], 0xA5, MAX_FRAME_SIZE - n);   // old junk after the frame, as on the radio
    return n;
  }
};

// MyMesh allocates its clock and packet pool with new and never frees them (a radio never destroys
// it); the harness does, so each input starts clean and LeakSanitizer sees only real leaks
class HostMesh : public MyMesh {
public:
  using MyMesh::MyMesh;
  ~HostMesh() { delete static_cast<StaticPoolPacketManager*>(_mgr); delete static_cast<ArduinoMillis*>(_ms); }
};

fs::FS g_fs;
HostLink* g_link = nullptr;

void checkString(const char* what, const char* s, size_t size) {
  if (memchr(s, 0, size) == NULL) {
    fprintf(stderr, "%s is not terminated within its %d bytes\n", what, (int) size);
    abort();
  }
}

void checkState(HostMesh& m) {
  NodePrefs* p = m.getNodePrefs();
  checkString("prefs.node_name", p->node_name, sizeof(p->node_name));
  checkString("prefs.ble_name", p->ble_name, sizeof(p->ble_name));
  checkString("prefs.default_scope_name", p->default_scope_name, sizeof(p->default_scope_name));
  if (!m.blockStateOk()) {   // the blocking rules (in the prefs), the last-blocked name, the recent senders
    fprintf(stderr, "blocking state is inconsistent\n");
    abort();
  }
  int n = m.getNumContacts();
  for (int i = 0; i < n; i++) {
    ContactInfo c;
    if (m.getContactByIdx(i, c)) checkString("contact name", c.name, sizeof(c.name));
  }
#ifdef MAX_GROUP_CHANNELS
  for (int i = 0; i < MAX_GROUP_CHANNELS; i++) {
    ChannelDetails ch;
    if (m.getChannel(i, ch)) checkString("channel name", ch.name, sizeof(ch.name));
  }
#endif
}

void writeSeeds(const char* dir);

}  // namespace

// rweather's RNG reads hardware noise; here it's a fixed sequence, so runs replay
static uint32_t g_rng_x = 3;
RNGClass::RNGClass() { }
RNGClass::~RNGClass() { }
void RNGClass::rand(uint8_t* data, size_t len) {
  for (size_t i = 0; i < len; i++) data[i] = (uint8_t) ((g_rng_x = g_rng_x * 1103515245u + 12345u) >> 16);
}
RNGClass RNG;

mesh::LocalIdentity radio_new_identity() {
  DetRNG rng;
  return mesh::LocalIdentity(&rng);
}

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  if (const char* dir = getenv("FUZZ_WRITE_SEEDS")) { writeSeeds(dir); exit(0); }
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  g_fs.clear();
  g_rng_x = 3;
  g_mock_millis = 1000;
  std::srand(1);
  radio_driver.rx.clear();
  radio_driver.sent.clear();
  radio_driver.n_sent = radio_driver.n_recv = 0;
  rtc_clock.setCurrentTime(1700000000);

  HostLink link;
  g_link = &link;
  DetRNG rng;
  SimpleMeshTables tables;
  DataStore store(g_fs, rtc_clock);
  HostMesh mesh(radio_driver, rng, rtc_clock, tables, store);
  try {
    store.begin();
    mesh.begin();
    mesh.startInterface(link);
    size_t i = 0;
    while (i < size) {
      size_t len = data[i++];
      if (len == 0) {
        g_mock_millis += 1000;
      } else {
        if (len > size - i) len = size - i;
        if (len == 0) break;   // the input ended mid-item
        link.in.emplace_back(data + i, data + i + len);
        i += len;
      }
      for (int k = 0; k < 3; k++) mesh.loop();
      checkState(mesh);
    }
    link.in.push_back({ CMD_SIGN_FINISH });   // a signing session left open holds an 8 KB buffer until then
    for (int k = 0; k < 20; k++) {   // let queued sends, retries and timeouts run out
      g_mock_millis += 500;
      mesh.loop();
    }
    checkState(mesh);
  } catch (const HarnessStop&) {
    // reboot, power off or OTA: on a radio nothing after it runs, and the restart frees everything.
    // Here the one thing left allocated is an open signing session's buffer: close it.
    link.in.clear();
    link.in.push_back({ CMD_SIGN_FINISH });
    try { mesh.loop(); } catch (const HarnessStop&) { }
  }
  g_link = nullptr;
  return 0;
}

namespace {

void writeSeeds(const char* dir) {
  int n = 0;
  auto save = [&](std::vector<std::vector<uint8_t>> frames) {
    std::vector<uint8_t> in;
    std::vector<uint8_t> start = { CMD_APP_START, 3, 'f', 'u', 'z', 'z' };
    frames.insert(frames.begin(), start);
    for (auto& f : frames) { in.push_back((uint8_t) f.size()); in.insert(in.end(), f.begin(), f.end()); }
    in.push_back(0);
    std::string path = std::string(dir) + "/seed" + std::to_string(n++);
    FILE* fp = fopen(path.c_str(), "wb");
    if (fp) { fwrite(in.data(), 1, in.size(), fp); fclose(fp); }
  };
  auto bytes = [](std::initializer_list<uint8_t> head, const char* text = "", size_t pad = 0, uint8_t fill = 0x11) {
    std::vector<uint8_t> f(head);
    f.insert(f.end(), text, text + strlen(text));
    f.insert(f.end(), pad, fill);
    return f;
  };

  // a contact: key, type, flags, path len, path, name, advert time, lat, lon, lastmod
  std::vector<uint8_t> contact = { CMD_ADD_UPDATE_CONTACT };
  for (int i = 0; i < PUB_KEY_SIZE; i++) contact.push_back((uint8_t) (0x21 + i));
  contact.push_back(ADV_TYPE_CHAT); contact.push_back(0x10); contact.push_back(2);
  for (int i = 0; i < MAX_PATH_SIZE; i++) contact.push_back(i < 2 ? (uint8_t) (0x31 + i) : 0);
  const char* name = "Friend";
  for (int i = 0; i < 32; i++) contact.push_back(i < (int) strlen(name) ? (uint8_t) name[i] : 0);
  for (int i = 0; i < 16; i++) contact.push_back((uint8_t) (i & 3));
  std::vector<uint8_t> key_prefix(contact.begin() + 1, contact.begin() + 1 + PUB_KEY_SIZE);

  auto withKey = [&](std::initializer_list<uint8_t> head, size_t key_len, const char* text = "") {
    std::vector<uint8_t> f(head);
    f.insert(f.end(), key_prefix.begin(), key_prefix.begin() + key_len);
    f.insert(f.end(), text, text + strlen(text));
    return f;
  };

  save({ contact });
  save({ contact, withKey({ CMD_SEND_TXT_MSG, TXT_TYPE_PLAIN, 0, 1, 2, 3, 4 }, 6, "hello there") });
  save({ contact, withKey({ CMD_SEND_TXT_MSG, TXT_TYPE_CLI_DATA, 0, 1, 2, 3, 4 }, 6, "get name") });
  save({ contact, withKey({ CMD_SEND_LOGIN }, PUB_KEY_SIZE, "password") });
  save({ contact, withKey({ CMD_SEND_STATUS_REQ }, PUB_KEY_SIZE) });
  save({ contact, withKey({ CMD_SEND_TELEMETRY_REQ, 0, 0, 0 }, PUB_KEY_SIZE) });
  save({ contact, withKey({ CMD_SEND_BINARY_REQ }, PUB_KEY_SIZE, "\x01\x02\x03") });
  save({ contact, withKey({ CMD_RESET_PATH }, PUB_KEY_SIZE) });
  save({ contact, withKey({ CMD_REMOVE_CONTACT }, PUB_KEY_SIZE) });
  save({ contact, withKey({ CMD_SHARE_CONTACT }, PUB_KEY_SIZE) });
  save({ contact, withKey({ CMD_EXPORT_CONTACT }, PUB_KEY_SIZE) });
  save({ contact, withKey({ CMD_GET_CONTACT_BY_KEY }, PUB_KEY_SIZE) });
  save({ contact, withKey({ CMD_GET_ADVERT_PATH, 0 }, PUB_KEY_SIZE) });
  save({ contact, withKey({ CMD_LOGOUT }, PUB_KEY_SIZE) });
  save({ contact, { CMD_GET_CONTACTS }, { CMD_SYNC_NEXT_MESSAGE } });
  save({ bytes({ CMD_SET_CHANNEL, 1 }, "Test", 28), bytes({ CMD_GET_CHANNEL, 1 }),
         bytes({ CMD_SEND_CHANNEL_TXT_MSG, 0, 1, 1, 2, 3, 4 }, "hi all") });
  save({ bytes({ CMD_SEND_CHANNEL_DATA, 0, 1, 0, 0 }, "data") });
  save({ bytes({ CMD_SET_ADVERT_NAME }, "My Radio") });
  save({ bytes({ CMD_SET_ADVERT_LATLON, 1, 2, 3, 4, 5, 6, 7, 8 }) });
  save({ bytes({ CMD_SET_RADIO_PARAMS, 0xA0, 0xDB, 0x0D, 0x00, 0x24, 0xF4, 0x00, 0x00, 7, 5 }) });
  save({ bytes({ CMD_SET_RADIO_TX_POWER, 22 }) });
  save({ bytes({ CMD_SET_TUNING_PARAMS, 1, 0, 0, 0, 2, 0, 0, 0 }) });
  save({ bytes({ CMD_SET_OTHER_PARAMS, 1, 0, 0, 0 }) });
  save({ bytes({ CMD_SET_DEVICE_TIME, 0x10, 0x20, 0x30, 0x66 }), bytes({ CMD_GET_DEVICE_TIME }) });
  save({ bytes({ CMD_SET_DEVICE_PIN, 0x40, 0xE2, 0x01, 0x00 }) });
  save({ bytes({ CMD_SET_CUSTOM_VAR }, "gps:1"), bytes({ CMD_GET_CUSTOM_VARS }) });
  save({ bytes({ CMD_SIGN_START }), bytes({ CMD_SIGN_DATA }, "to be signed"), bytes({ CMD_SIGN_FINISH }) });
  save({ bytes({ CMD_SEND_TRACE_PATH, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x31, 0x32 }) });
  save({ bytes({ CMD_SEND_RAW_DATA, 2, 0x31, 0x32 }, "raw") });
  save({ bytes({ CMD_SEND_RAW_PACKET, 0x11, 0 }, "packet") });
  save({ bytes({ CMD_SEND_CONTROL_DATA, 0x80 }, "", 8) });
  save({ bytes({ CMD_SEND_PATH_DISCOVERY_REQ, 0 }, "", PUB_KEY_SIZE, 0x21) });
  save({ bytes({ CMD_SEND_ANON_REQ }, "", PUB_KEY_SIZE + 8, 0x21) });
  save({ bytes({ CMD_SET_FLOOD_SCOPE_KEY }, "", 16, 0x44) });
  save({ bytes({ CMD_SET_DEFAULT_FLOOD_SCOPE }, "#test"), bytes({ CMD_GET_DEFAULT_FLOOD_SCOPE }) });
  save({ bytes({ CMD_SET_AUTOADD_CONFIG, 1 }), bytes({ CMD_GET_AUTOADD_CONFIG }) });
  save({ bytes({ CMD_SET_PATH_HASH_MODE, 0, 1 }) });
  save({ bytes({ CMD_IMPORT_CONTACT }, "", 120, 0x21) });
  save({ bytes({ CMD_IMPORT_PRIVATE_KEY }, "", 64, 0x33), bytes({ CMD_EXPORT_PRIVATE_KEY }) });
  save({ bytes({ CMD_DEVICE_QUERY, 3 }), bytes({ CMD_GET_BATT_AND_STORAGE }), bytes({ CMD_GET_STATS, 0 }),
         bytes({ CMD_GET_STATS, 1 }), bytes({ CMD_GET_STATS, 2 }), bytes({ CMD_GET_TUNING_PARAMS }),
         bytes({ CMD_GET_ALLOWED_REPEAT_FREQ }), bytes({ CMD_HAS_CONNECTION }, "", PUB_KEY_SIZE, 0x21),
         bytes({ CMD_SEND_SELF_ADVERT, 1 }) });
  for (const char* cmd : { "uptime", "help", "get crypto", "set name x", "set crypto.ch v2 Public", "get radio",
                           "mt on", "set mt.freq 907.5", "wx on", "dmg on", "find me", "clone status", "get acl" }) {
    save({ bytes({ CMD_RUN_CLI_COMMAND }, cmd) });
  }
  // blocking: rules of each kind, the lists, and /block typed in a channel and in a DM
  save({ bytes({ CMD_RUN_CLI_COMMAND }, "block user bob*"), bytes({ CMD_RUN_CLI_COMMAND }, "block msg *spam*"),
         bytes({ CMD_RUN_CLI_COMMAND }, "block key 00010203040506"), bytes({ CMD_RUN_CLI_COMMAND }, "block key 00*"),
         bytes({ CMD_RUN_CLI_COMMAND }, "get block.list"), bytes({ CMD_RUN_CLI_COMMAND }, "block test bob: hi"),
         bytes({ CMD_RUN_CLI_COMMAND }, "unblock 1"), bytes({ CMD_RUN_CLI_COMMAND }, "get block.last") });
  save({ bytes({ CMD_RUN_CLI_COMMAND }, "set dbg on"), bytes({ CMD_SEND_CHANNEL_TXT_MSG, 0, 0, 1, 2, 3, 3 }, "/help") });
  save({ bytes({ CMD_SEND_CHANNEL_TXT_MSG, 0, 0, 1, 2, 3, 4 }, "/block bob"),
         bytes({ CMD_SEND_CHANNEL_TXT_MSG, 0, 0, 1, 2, 3, 5 }, "/block") });
  save({ contact, withKey({ CMD_SEND_TXT_MSG, TXT_TYPE_PLAIN, 0, 1, 2, 3, 4 }, 6, "/block") });
  fprintf(stderr, "wrote %d seeds to %s\n", n, dir);
}

}  // namespace
