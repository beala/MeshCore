// Runs every repeater/room CLI command, with many kinds of arguments, under AddressSanitizer.
// Each reply goes into a heap buffer of exactly the size the firmware gives it (160 bytes), so a
// reply that runs past the end fails the test instead of overwriting the radio's stack.

#include <gtest/gtest.h>
#include <vector>

#include "cli_rig.h"
#include <helpers/StatsFormatHelper.h>
#include <helpers/TelemDeltas.h>
#include <helpers/ClientACL.h>


namespace {

// command words, from the strings CommonCLI and CommonRadioPrefs compare against
const char* const WORDS[] = {
  "adc.multiplier", "advert", "advert.interval", "advert.zerohop", "allow.read.only", "board",
  "bootloader.ver", "bridge.baud", "bridge.channel", "bridge.delay", "bridge.enabled", "bridge.secret",
  "bridge.source", "bridge.type", "clear stats", "clock", "clock sync", "extra.sf", "fem_rxgain", "fem_txgain",
  "flood.advert.interval", "flood.max", "flood.max.advert", "flood.max.unscoped", "freq", "af",
  "agc.reset.interval", "cad", "direct.txdelay", "dutycycle", "flood.retry", "flood.retry.stats",
  "flood.retry.wait", "int.thresh", "multi.acks", "path.hash.mode", "radio", "radio.rxgain", "rxdelay", "tx",
  "txdelay", "gps", "gps advert", "gps diag", "gps off", "gps on", "gps setloc", "gps sync", "gps fix",
  "gps once", "gps period", "gps firstfix", "gps fix_stats", "gps guard", "gps guard on", "gps guard off",
  "gps guard accept", "gps fence", "gps ref", "advert.loc", "loc", "guest.password",
  "lat", "lon", "log", "loop.detect", "name", "neighbor.remove", "neighbors", "owner.info", "password",
  "powersaving", "powersaving off", "powersaving on", "prv.key", "public.key", "pwrmgt.bootmv",
  "pwrmgt.bootreason", "pwrmgt.source", "pwrmgt.support", "region", "region def", "region home",
  "region list", "region put", "region remove", "region load", "region save", "region allowf",
  "region denyf", "repeat", "role", "route", "route admins", "route all", "sensor get", "sensor list", "sensor set", "stats-core",
  "stats-packets", "stats-radio", "tempradio", "time", "ver", "prefs", "share", "rx", "power",
};

const char* const PREFIXES[] = { "", "set ", "get " };

std::vector<std::string> args() {
  return {
    "", "0", "1", "-1", "255", "65535", "4294967295", "4294967296", "-2147483649", "99999999999999999999",
    "1e308", "-1e308", "nan", "inf", "0.000001", "908.0,62.5,7,5", "908,62.5,7,5,99", ",,,,,", "on", "off",
    "%s%s%s%n%n", "%99999d", "a b c d e f g", std::string(150, 'A'), std::string(158, '9'),
    // 40 two-byte and 40 four-byte UTF-8 characters
    [] { std::string s; for (int i = 0; i < 40; i++) s += "\xC3\xA9"; return s; }(),
    [] { std::string s; for (int i = 0; i < 40; i++) s += "\xF0\x9F\x93\xBB"; return s; }(),
    "*", "#", "[]", "\\", "abc:def", "parent.child.grandchild.too-long-region-name-for-the-field",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    "0123456789abcdef0123456789abcdef",
  };
}

}  // namespace

TEST(CommonCLI, EveryCommandFitsTheReplyBuffer) {
  Rig rig;
  int runs = 0;
  for (const char* prefix : PREFIXES) {
    for (const char* word : WORDS) {
      for (const std::string& arg : args()) {
        std::string command = std::string(prefix) + word + (arg.empty() ? "" : " " + arg);
        std::string reply = rig.run(command);
        EXPECT_LT(reply.size(), REPLY_SIZE) << command;
        runs++;
      }
    }
  }
  EXPECT_GT(runs, 5000);
}

TEST(CommonCLI, RegionsFillUpWithoutOverrun) {
  Rig rig;
  for (int i = 0; i < 100; i++) {
    std::string name = "region-" + std::to_string(i) + "-with-a-long-name";
    rig.run("region put " + name);
    rig.run("region put " + name + ".child " + name);
  }
  EXPECT_LT(rig.run("region list").size(), REPLY_SIZE);
  EXPECT_LT(rig.run("region").size(), REPLY_SIZE);
  EXPECT_LT(rig.run("get region").size(), REPLY_SIZE);
}

TEST(CommonCLI, LongNamesAndPasswordsRoundTrip) {
  Rig rig;
  rig.run("set name " + std::string(100, 'N'));
  rig.run("set owner.info " + std::string(150, 'O'));
  rig.run("set password " + std::string(100, 'P'));
  rig.run("set guest.password " + std::string(100, 'G'));
  EXPECT_LT(rig.run("get name").size(), REPLY_SIZE);
  EXPECT_LT(rig.run("get owner.info").size(), REPLY_SIZE);
  EXPECT_LT(rig.run("get password").size(), REPLY_SIZE);
  EXPECT_LT(rig.run("get guest.password").size(), REPLY_SIZE);
}

namespace {
class FullPacketManager : public mesh::PacketManager {
public:
  mesh::Packet* allocNew() override { return nullptr; }
  void free(mesh::Packet*) override { }
  void queueOutbound(mesh::Packet*, uint8_t, uint32_t) override { }
  mesh::Packet* getNextOutbound(uint32_t) override { return nullptr; }
  int getOutboundCount(uint32_t) const override { return 2147483647; }
  int getOutboundTotal() const override { return 2147483647; }
  int getFreeCount() const override { return 0; }
  mesh::Packet* getOutboundByIdx(int) override { return nullptr; }
  mesh::Packet* removeOutboundByIdx(int) override { return nullptr; }
  void queueInbound(mesh::Packet*, uint32_t) override { }
  mesh::Packet* getNextInbound(uint32_t) override { return nullptr; }
};
}  // namespace

TEST(CommonCLI, RouteAdminsRoundTrips) {
  Rig rig;
  EXPECT_EQ(rig.run("get route"), "> all");
  EXPECT_EQ(rig.run("set route admins").rfind("OK", 0), 0u);
  EXPECT_EQ(rig.prefs.route_admins_only, 1);
  EXPECT_EQ(rig.run("get route"), "> admins");
  EXPECT_EQ(rig.run("set route bogus").rfind("Error", 0), 0u);
  EXPECT_EQ(rig.prefs.route_admins_only, 1);
  EXPECT_EQ(rig.run("set route all"), "OK");
  EXPECT_EQ(rig.prefs.route_admins_only, 0);
}

TEST(StatsFormatHelper, CoreStatsFitWithLargestValues) {
  TestBoard board;
  TestMillis ms;
  FullPacketManager mgr;
  char* reply = (char*) malloc(REPLY_SIZE);
  StatsFormatHelper::formatCoreStats(reply, board, ms, 0xFFFF, &mgr);
  EXPECT_LT(strlen(reply), REPLY_SIZE);
  free(reply);
}

// ---- telemetry subscriptions: the subscriber picks the LPP types, and with them each entry's size ----

// Walks a list the way telemHasChanged does (repeater and sensor), reading and writing each value in
// heap copies of the two 14-byte arrays, so a step past either end fails under AddressSanitizer.
static int walkDeltas(const uint8_t* list, uint8_t len) {
  uint8_t* deltas = (uint8_t*) malloc(telemdeltas::MAX_LEN);
  uint8_t* prev = (uint8_t*) malloc(telemdeltas::MAX_LEN);
  memset(deltas, 0, telemdeltas::MAX_LEN);
  memset(prev, 0, telemdeltas::MAX_LEN);
  memcpy(deltas, list, len <= telemdeltas::MAX_LEN ? len : telemdeltas::MAX_LEN);
  int entries = 0;
  uint8_t i = 0, sz;
  while (telemdeltas::entryAt(deltas, len, i, sz)) {
    uint8_t t = deltas[i + 1];
    prev[i] = deltas[i];
    prev[i + 1] = t;
    if (t == LPP_GPS) {   // the sensor reads a 4-byte distance and copies a raw 9-byte position
      volatile float d = LPPData::getFloat(&deltas[i + 2], 4, LPPData::getMultiplier(LPP_DISTANCE), false);
      (void)d;
      memset(&prev[i + 2], 0xAA, 9);
    } else if (telemdeltas::isNumber(t, sz)) {
      volatile float d = LPPData::getFloat(&deltas[i + 2], sz, LPPData::getMultiplier(t), LPPData::isSigned(t));
      (void)d;
      LPPData::putFloat(&prev[i + 2], -1.0f, sz, LPPData::getMultiplier(t), LPPData::isSigned(t));
    }
    i += 2 + sz;
    entries++;
  }
  free(deltas);
  free(prev);
  return entries;
}

TEST(TelemDeltas, ListThatOverranIsRefusedAndNeverWalkedPastTheEnd) {
  // battery + temperature + GPS: 14 bytes, accepted before, and the GPS value ran 5 bytes past prev_telem
  const uint8_t bad[14] = { 1, LPP_VOLTAGE, 0, 10,  1, LPP_TEMPERATURE, 0, 5,  1, LPP_GPS, 0, 0, 0, 50 };
  EXPECT_FALSE(telemdeltas::fits(bad, sizeof(bad)));
  EXPECT_EQ(2, walkDeltas(bad, sizeof(bad)));   // a list stored by older firmware: stops before the GPS entry

  ClientInfo c;
  memset(&c, 0, sizeof(c));
  memset(c.extra.sensor.prev_telem, 0x55, sizeof(c.extra.sensor.prev_telem));
  EXPECT_FALSE(telemdeltas::store(c.extra.sensor.min_deltas, c.extra.sensor.prev_telem, c.extra.sensor.min_deltas_len, bad, sizeof(bad)));
  EXPECT_EQ(0, c.extra.sensor.min_deltas_len);          // nothing stored
  EXPECT_EQ(0x55, c.extra.sensor.prev_telem[0]);

  const uint8_t good[11] = { 1, LPP_VOLTAGE, 0, 10,  1, LPP_TEMPERATURE, 0, 5,  2, LPP_RELATIVE_HUMIDITY, 4 };
  EXPECT_TRUE(telemdeltas::store(c.extra.sensor.min_deltas, c.extra.sensor.prev_telem, c.extra.sensor.min_deltas_len, good, sizeof(good)));
  EXPECT_EQ(11, c.extra.sensor.min_deltas_len);
  EXPECT_EQ(0, c.extra.sensor.prev_telem[0]);           // old snapshot cleared
  EXPECT_EQ(3, walkDeltas(good, sizeof(good)));

  const uint8_t gps_only[6] = { 1, LPP_GPS, 0, 0, 0, 50 };   // a GPS entry alone fits (11 bytes of 14)
  EXPECT_TRUE(telemdeltas::fits(gps_only, sizeof(gps_only)));
  EXPECT_EQ(1, walkDeltas(gps_only, sizeof(gps_only)));

  EXPECT_FALSE(telemdeltas::store(c.extra.sensor.min_deltas, c.extra.sensor.prev_telem, c.extra.sensor.min_deltas_len, good, 2));    // too short
  EXPECT_FALSE(telemdeltas::fits(good, 15));                                                                                       // too long
}

TEST(TelemDeltas, EveryTypeAtEveryOffsetStaysInside) {
  uint8_t list[14];
  for (int len = 0; len <= 20; len++) {
    for (int t1 = 0; t1 < 256; t1++) {
      for (int t2 = 0; t2 < 256; t2 += 3) {
        memset(list, 0xFF, sizeof(list));
        for (int pos = 1; pos < 14; pos += 2) list[pos] = (uint8_t)(pos < 7 ? t1 : t2);
        list[1] = (uint8_t)t1;
        walkDeltas(list, (uint8_t)len);   // AddressSanitizer is the check
      }
    }
  }
  uint32_t seed = 12345;
  for (int n = 0; n < 200000; n++) {
    for (auto& b : list) { seed = seed * 1664525u + 1013904223u; b = (uint8_t)(seed >> 24); }
    walkDeltas(list, (uint8_t)(seed % 15));
  }
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
