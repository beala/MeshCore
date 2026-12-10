// Runs in native_cli (platformio.ini): NodePrefs needs the radio prefs, which need test/cli_mocks/target.h
#include <RNG.h>   // first: MeshCore.h #defines SEED_SIZE, which RNG.h uses as a name
#include <gtest/gtest.h>

#include <cstdio>
#include <cstring>
#include <string>

#include "../../src/helpers/CompanionNodePrefs.h"

// rweather's RNG stand-in (the crypto library is linked in this env; nothing here uses it)
RNGClass::RNGClass() { }
RNGClass::~RNGClass() { }
void RNGClass::rand(uint8_t* data, size_t len) { memset(data, 0, len); }
RNGClass RNG;

class ReplayStream : public Stream {
  const char* _text;
  int _pos = 0;
  int _len;

public:
  explicit ReplayStream(const char* text) : _text(text), _len(strlen(text)) { }

  int available() override { return _len - _pos; }
  int read() override { return _pos < _len ? _text[_pos++] : -1; }
  int peek() override { return _pos < _len ? _text[_pos] : -1; }
};

class CaptureStream : public Stream {
  std::string _text;

  size_t emit(long long value) {
    char text[24];
    int length = snprintf(text, sizeof(text), "%lld", value);
    return write(reinterpret_cast<const uint8_t*>(text), length);
  }

public:
  size_t write(uint8_t value) override {
    _text.push_back(static_cast<char>(value));
    return 1;
  }

  size_t write(const uint8_t* buffer, size_t size) override {
    _text.append(reinterpret_cast<const char*>(buffer), size);
    return size;
  }

  size_t print(unsigned char value, int = DEC) override { return emit(value); }
  size_t print(int value, int = DEC) override { return emit(value); }
  size_t print(unsigned int value, int = DEC) override { return emit(value); }
  size_t print(long value, int = DEC) override { return emit(value); }
  size_t print(unsigned long value, int = DEC) override { return emit(value); }
  size_t print(long long value, int = DEC) override { return emit(value); }
  size_t print(unsigned long long value, int = DEC) override { return emit(value); }
  size_t print(double value, int digits = 2) override {
    char text[32];
    int length = snprintf(text, sizeof(text), "%.*f", digits, value);
    return write(reinterpret_cast<const uint8_t*>(text), length);
  }

  const std::string& text() const { return _text; }
};

#if 0
// Re-enable test once we can SET fem_ values in companion
TEST(CompanionNodePrefs, RxGainSettingsRoundTripIndependently) {
  NodePrefs saved;
  saved.rx_boosted_gain = 0;
  saved.radio_fem_rxgain = 1;
  saved.radio_fem_txgain = 0;

  CaptureStream output;
  ASSERT_TRUE(saved.saveSerial(output));
  EXPECT_NE(std::string::npos, output.text().find("rxgain:0"));
  EXPECT_NE(std::string::npos, output.text().find("fem_rxgain:1"));
  EXPECT_NE(std::string::npos, output.text().find("fem_txgain:0"));

  ReplayStream input("{radio:{rxgain:1,fem_rxgain:0,fem_txgain:1}}");
  NodePrefs loaded;
  loaded.rx_boosted_gain = 0;
  loaded.radio_fem_rxgain = 1;
  loaded.radio_fem_txgain = 0;

  ASSERT_TRUE(loaded.loadSerial(input));
  EXPECT_EQ(1, loaded.rx_boosted_gain);
  EXPECT_EQ(0, loaded.radio_fem_rxgain);
  EXPECT_EQ(1, loaded.radio_fem_txgain);
}
#endif

// ---------------------------------------------------------------- blocking rules in the settings

static void addRule(block::List& l, block::Kind k, bool flag, const char* data) {
  ASSERT_GE(l.add(k, flag, (const uint8_t*) data, (int) strlen(data)), 0) << data;
}

TEST(CompanionNodePrefs, BlockRulesRoundTrip) {
  NodePrefs saved;
  block::List l(saved.block_rules);
  ASSERT_TRUE(l.load(0, 0));
  // rules from the first 32-byte key into the last: 8 rules of 32 bytes fill all 256
  std::string p(31, 'x');
  for (int i = 0; i < 8; i++) {
    p[0] = (char) ('a' + i);
    p[30] = i == 7 ? '"' : '\\';   // bytes the hex form must carry as they are
    addRule(l, i & 1 ? block::KIND_MSG : block::KIND_NAME, i == 2, p.c_str());
  }
  ASSERT_EQ(256, l.used());

  CaptureStream output;
  ASSERT_TRUE(saved.saveSerial(output));
  EXPECT_NE(std::string::npos, output.text().find("block:{n:8,u:256,r0:\""));
  EXPECT_NE(std::string::npos, output.text().find(",r7:\""));

  NodePrefs loaded;
  memset(loaded.block_rules, 0x77, sizeof(loaded.block_rules));   // whatever was there before
  loaded.clearBlockRules();
  ReplayStream input(output.text().c_str());
  ASSERT_TRUE(loaded.loadSerial(input));
  EXPECT_EQ(0, memcmp(saved.block_rules, loaded.block_rules, BLOCK_BUF_SIZE));
  block::List back(loaded.block_rules);
  EXPECT_TRUE(back.load(loaded.block_n, loaded.block_u));
  EXPECT_EQ(8, back.count());
}

TEST(CompanionNodePrefs, BlockRulesFewWriteOnlyTheKeysInUse) {
  NodePrefs saved;
  block::List l(saved.block_rules);
  l.load(0, 0);
  addRule(l, block::KIND_NAME, true, "bob");
  uint8_t key[7] = { 1, 2, 3, 4, 5, 6, 7 };
  ASSERT_EQ(1, l.add(block::KIND_KEY, false, key, 7));
  CaptureStream output;
  ASSERT_TRUE(saved.saveSerial(output));
  EXPECT_NE(std::string::npos, output.text().find("block:{n:2,u:12,r0:\"83626F6247010203040506070000"));
  EXPECT_EQ(std::string::npos, output.text().find("r1:"));

  NodePrefs loaded;
  ReplayStream input(output.text().c_str());
  ASSERT_TRUE(loaded.loadSerial(input));
  block::List back(loaded.block_rules);
  EXPECT_TRUE(back.load(loaded.block_n, loaded.block_u));
  EXPECT_EQ(2, back.count());
  uint8_t other[32] = { 1, 2, 3, 4, 5, 6, 7, 9 };
  EXPECT_EQ(1, back.onSender(other, 32, "x", 1, false, block::WHAT_ADVERT));
}

TEST(CompanionNodePrefs, NoBlockRulesWritesNothing) {
  NodePrefs saved;
  CaptureStream output;
  ASSERT_TRUE(saved.saveSerial(output));
  EXPECT_EQ(std::string::npos, output.text().find("block:"));
}

TEST(CompanionNodePrefs, OldSettingsFileLoadsAsNoRules) {
  ReplayStream input("{name:\"old\",radio:{freq:910.525,sf:7}}");
  NodePrefs loaded;
  ASSERT_TRUE(loaded.loadSerial(input));
  block::List l(loaded.block_rules);
  EXPECT_TRUE(l.load(loaded.block_n, loaded.block_u));
  EXPECT_FALSE(l.damaged());
  EXPECT_EQ(0, l.count());
}

TEST(CompanionNodePrefs, BlockRulesMissingAMiddleKeyLoadAsDamaged) {
  NodePrefs saved;
  block::List l(saved.block_rules);
  l.load(0, 0);
  std::string p(31, 'q');
  for (int i = 0; i < 4; i++) { p[0] = (char) ('a' + i); addRule(l, block::KIND_NAME, false, p.c_str()); }
  CaptureStream output;
  ASSERT_TRUE(saved.saveSerial(output));
  std::string text = output.text();
  size_t a = text.find(",r1:\"");
  ASSERT_NE(std::string::npos, a);
  size_t b = text.find('"', text.find('"', a) + 1);
  text.erase(a, b - a + 1);   // r1 lost
  NodePrefs loaded;
  ReplayStream input(text.c_str());
  ASSERT_TRUE(loaded.loadSerial(input));
  block::List back(loaded.block_rules);
  EXPECT_FALSE(back.load(loaded.block_n, loaded.block_u));
  EXPECT_TRUE(back.damaged());
  EXPECT_EQ(0, back.count());
}

TEST(CompanionNodePrefs, BlockRulesWithTheWrongCountLoadAsDamaged) {
  NodePrefs saved;
  block::List l(saved.block_rules);
  l.load(0, 0);
  addRule(l, block::KIND_NAME, false, "bob");
  CaptureStream output;
  ASSERT_TRUE(saved.saveSerial(output));
  std::string text = output.text();
  size_t a = text.find("block:{n:1,");
  ASSERT_NE(std::string::npos, a);
  text.replace(a, 11, "block:{n:2,");
  NodePrefs loaded;
  ReplayStream input(text.c_str());
  ASSERT_TRUE(loaded.loadSerial(input));
  block::List back(loaded.block_rules);
  EXPECT_FALSE(back.load(loaded.block_n, loaded.block_u));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

// ---------------------------------------------------------------- quiet channels in the settings

TEST(CompanionNodePrefs, QuietChannelsRoundTrip) {
  NodePrefs saved;
  for (int i = 0; i < QUIET_ID_LEN; i++) {
    saved.quiet_ids[1 * QUIET_ID_LEN + i] = (uint8_t) (0x10 + i);     // the second place
    saved.quiet_ids[7 * QUIET_ID_LEN + i] = (uint8_t) (0xF0 + i);     // the last
  }
  CaptureStream output;
  ASSERT_TRUE(saved.saveSerial(output));
  EXPECT_NE(std::string::npos, output.text().find("quiet:{c1:\""));
  EXPECT_NE(std::string::npos, output.text().find(",c7:\""));
  EXPECT_EQ(std::string::npos, output.text().find("c0:"));   // only the places in use

  NodePrefs loaded;
  memset(loaded.quiet_ids, 0x77, sizeof(loaded.quiet_ids));   // whatever was there before
  loaded.clearQuiet();
  ReplayStream input(output.text().c_str());
  ASSERT_TRUE(loaded.loadSerial(input));
  EXPECT_EQ(0, memcmp(saved.quiet_ids, loaded.quiet_ids, sizeof(saved.quiet_ids)));
}

TEST(CompanionNodePrefs, NoQuietChannelsWritesNothingAndOldSettingsLoad) {
  NodePrefs saved;
  strcpy(saved.node_name, "plain");
  CaptureStream output;
  ASSERT_TRUE(saved.saveSerial(output));
  EXPECT_EQ(std::string::npos, output.text().find("quiet"));   // the file is as it was before the feature

  NodePrefs loaded;   // and such a file, from a release without it, loads with none quiet
  loaded.clearQuiet();
  ReplayStream input(output.text().c_str());
  ASSERT_TRUE(loaded.loadSerial(input));
  EXPECT_STREQ("plain", loaded.node_name);
  EXPECT_FALSE(loaded.anyQuiet());
}
