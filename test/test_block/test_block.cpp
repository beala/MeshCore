// Blocking (src/helpers/BlockList.*): the matcher, the rule store and its load check, key rules,
// the checks on received texts, and every reply written into a buffer of exactly the cap.
// Run under AddressSanitizer too: pio test -e native_asan -f test_block
#include <gtest/gtest.h>
#include <helpers/BlockList.h>
#include <string.h>
#include <string>
#include <vector>

using namespace block;

static bool m(const char* p, const char* t) { return match(p, (int) strlen(p), t, (int) strlen(t)); }

// ---------------------------------------------------------------- the matcher

TEST(BlockMatch, Literal) {
  EXPECT_TRUE(m("bob", "bob"));
  EXPECT_FALSE(m("bob", "bobby"));
  EXPECT_FALSE(m("bob", "bo"));
  EXPECT_FALSE(m("bob", ""));
  EXPECT_TRUE(m("", ""));
  EXPECT_FALSE(m("", "a"));
}

TEST(BlockMatch, Case) {
  EXPECT_TRUE(m("bob", "BoB"));
  EXPECT_TRUE(m("BOB", "bob"));
  EXPECT_FALSE(m("\xC3\xA9", "\xC3\x89"));   // é vs É: only ASCII letters fold
}

TEST(BlockMatch, Star) {
  EXPECT_TRUE(m("*", ""));
  EXPECT_TRUE(m("*", "anything"));
  EXPECT_TRUE(m("bob*", "bob"));
  EXPECT_TRUE(m("bob*", "Bobby"));
  EXPECT_TRUE(m("*bob", "big bob"));
  EXPECT_TRUE(m("*buy crypto*", "hey, BUY CRYPTO now"));
  EXPECT_FALSE(m("*buy crypto*", "buy some crypto"));
  EXPECT_TRUE(m("a*b*c", "aXXbYYc"));
  EXPECT_FALSE(m("a*b*c", "aXXbYY"));
  EXPECT_TRUE(m("a**b", "ab"));
  EXPECT_TRUE(m("*a*a*a*", "banana a"));
}

TEST(BlockMatch, Question) {
  EXPECT_TRUE(m("b?b", "bob"));
  EXPECT_FALSE(m("b?b", "bb"));
  EXPECT_FALSE(m("?", ""));
  EXPECT_FALSE(m("b?b", "b\xC3\xA9" "b"));   // ? is one byte: é is two
  EXPECT_TRUE(m("b*b", "b\xC3\xA9" "b"));
}

TEST(BlockMatch, Escapes) {
  EXPECT_TRUE(m("a\\*b", "a*b"));
  EXPECT_FALSE(m("a\\*b", "aXb"));
  EXPECT_TRUE(m("a\\?", "a?"));
  EXPECT_FALSE(m("a\\?", "ab"));
  EXPECT_TRUE(m("a\\\\b", "a\\b"));
  EXPECT_TRUE(m("a\\", "a\\"));       // a '\' at the end is itself (refused when typed)
  EXPECT_TRUE(m("*\\**", "x*y"));
  EXPECT_FALSE(m("*\\**", "xy"));
}

TEST(BlockMatch, LengthsNotTerminators) {
  const char pat[3] = { 'b', 'o', 'b' };   // no terminator
  const char text[] = "bobXX";
  EXPECT_TRUE(match(pat, 3, text, 3));
  EXPECT_FALSE(match(pat, 3, text, 5));
  EXPECT_FALSE(match(pat, -1, text, 3));
  EXPECT_FALSE(match(pat, 3, text, -1));
}

TEST(BlockMatch, LongWorstCaseIsBounded) {
  std::string t(160, 'a');
  EXPECT_FALSE(m("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b", t.c_str()));
  EXPECT_TRUE(m("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a", t.c_str()));
}

TEST(BlockMatch, NameEnd) {
  EXPECT_EQ(3, nameEnd("Bob: hi", 7));
  EXPECT_EQ(-1, nameEnd("no name here", 12));
  EXPECT_EQ(-1, nameEnd(": hi", 4));          // nothing before it
  EXPECT_EQ(3, nameEnd("Bob: a: b", 9));      // the first one
  EXPECT_EQ(-1, nameEnd("Bob:", 4));
}

TEST(BlockMatch, EscapeName) {
  char out[BLOCK_MAX_PATTERN + 1];
  EXPECT_EQ(3, escapeName("bob", 3, out));
  EXPECT_STREQ("bob", out);
  EXPECT_EQ(9, escapeName("a*b?c\\", 6, out));   // three escapes: 6 bytes + 3
  EXPECT_STREQ("a\\*b\\?c\\\\", out);
  EXPECT_TRUE(m(out, "a*b?c\\"));
  EXPECT_FALSE(m(out, "aXb?c\\"));
  std::string s31(31, 'x');
  EXPECT_EQ(31, escapeName(s31.c_str(), 31, out));
  std::string s30star(30, 'x');
  s30star += '*';
  EXPECT_EQ(-1, escapeName(s30star.c_str(), 31, out));   // 32 with the escape: refused, not cut
}

TEST(BlockMatch, ShowText) {
  char out[32];
  EXPECT_EQ(3, showText(out, sizeof(out), "a\nb", 3));
  EXPECT_STREQ("a?b", out);
  // a cut inside a 3-byte character drops all of it
  EXPECT_EQ(2, showText(out, 5, "ab\xE2\x9A\x99", 5));
  EXPECT_STREQ("ab", out);
  EXPECT_EQ(5, showText(out, 6, "ab\xE2\x9A\x99", 5));
  std::string longname(40, 'n');
  EXPECT_EQ(31, showText(out, sizeof(out), longname.c_str(), 40));
}

// a heap buffer of exactly cap bytes, so ASAN sees one byte past it
struct Exact {
  char* p;
  explicit Exact(size_t cap) { p = (char*) malloc(cap); memset(p, 0x55, cap); }
  ~Exact() { free(p); }
};

// ---------------------------------------------------------------- the store

struct Store {
  uint8_t buf[BLOCK_BUF_SIZE];
  List list;
  Store() : list(buf) { memset(buf, 0, sizeof(buf)); list.load(0, 0); }
  int addName(const char* p, bool user = false) { return list.add(KIND_NAME, user, (const uint8_t*) p, (int) strlen(p)); }
  int addMsg(const char* p) { return list.add(KIND_MSG, false, (const uint8_t*) p, (int) strlen(p)); }
  std::string cmd(const char* c, Known* k = nullptr) {
    char out[BLOCK_REPLY_CAP];
    bool changed = false;
    Seen seen;
    EXPECT_TRUE(list.command(c, k, seen, out, sizeof(out), changed));
    return out;
  }
};

TEST(BlockStore, AddFindRemove) {
  Store s;
  EXPECT_EQ(0, s.addName("bob", true));
  EXPECT_EQ(1, s.addMsg("*crypto*"));
  EXPECT_EQ(2, s.addName("eve"));
  EXPECT_EQ(3, s.list.count());
  EXPECT_EQ(4 + 9 + 4, s.list.used());
  EXPECT_EQ(1, s.list.find(KIND_MSG, false, (const uint8_t*) "*CRYPTO*", 8));
  EXPECT_EQ(-(3 + 0), s.addName("BOB", true));   // the same, letters in either case
  EXPECT_EQ(3, s.addName("bob"));                // a name rule without mentions is another rule
  EXPECT_TRUE(s.list.remove(1));                 // from the middle
  EXPECT_EQ(3, s.list.count());
  Rule r;
  ASSERT_TRUE(s.list.rule(1, r));
  EXPECT_EQ(KIND_NAME, r.kind);
  EXPECT_EQ(0, memcmp(r.data, "eve", 3));
  int c, u;
  EXPECT_TRUE(List::walk(s.buf, c, u));
  EXPECT_EQ(3, c);
  EXPECT_EQ(u, s.list.used());
  EXPECT_FALSE(s.list.remove(3));
  EXPECT_FALSE(s.list.remove(-1));
}

TEST(BlockStore, BadRulesRefused) {
  Store s;
  std::string p32(32, 'x');
  EXPECT_EQ(-2, s.list.add(KIND_NAME, false, (const uint8_t*) p32.c_str(), 32));
  EXPECT_EQ(-2, s.list.add(KIND_NAME, false, (const uint8_t*) "", 0));
  EXPECT_EQ(-2, s.list.add(KIND_MSG, true, (const uint8_t*) "x", 1));
  EXPECT_EQ(-2, s.list.add(KIND_KEY, false, (const uint8_t*) "abc", 3));   // one radio: 7 bytes
  EXPECT_EQ(-2, s.list.add(KIND_MSG, false, (const uint8_t*) "a\nb", 3));   // a control byte
  uint8_t k7[7] = { 0, 1, 2, 3, 4, 5, 6 };
  EXPECT_EQ(0, s.list.add(KIND_KEY, false, k7, 7));   // key bytes can be anything
  s.list.remove(0);
  EXPECT_EQ(0, s.list.count());
}

TEST(BlockStore, FullByBytes) {
  Store s;
  std::string p(31, 'a');
  int n = 0;
  for (; n < 20; n++) {
    p[0] = (char) ('a' + n);
    if (s.list.add(KIND_NAME, false, (const uint8_t*) p.c_str(), 31) < 0) break;
  }
  EXPECT_EQ(8, n);   // 8 x 32 bytes = 256
  EXPECT_EQ(256, s.list.used());
  EXPECT_EQ(-1, s.addName("x"));
  int c, u;
  EXPECT_TRUE(List::walk(s.buf, c, u));
  EXPECT_EQ(8, c);
  EXPECT_EQ(256, u);
  EXPECT_TRUE(s.list.load(8, 256));   // a full buffer with no end byte loads
}

TEST(BlockStore, FullByCount) {
  Store s;
  char p[4] = "a0";
  for (int i = 0; i < BLOCK_MAX_RULES; i++) {
    p[0] = (char) ('a' + i / 10);
    p[1] = (char) ('0' + i % 10);
    ASSERT_EQ(i, s.addName(p));
  }
  EXPECT_EQ(-1, s.addName("zz"));
  EXPECT_EQ(BLOCK_MAX_RULES * 3, s.list.used());
}

TEST(BlockStore, Clear) {
  Store s;
  s.addName("bob");
  s.list.clear();
  EXPECT_EQ(0, s.list.count());
  for (int i = 0; i < BLOCK_BUF_SIZE; i++) ASSERT_EQ(0, s.buf[i]);
}

// ---------------------------------------------------------------- the load check

static void expectDamaged(const std::vector<uint8_t>& bytes, int count, int used) {
  uint8_t buf[BLOCK_BUF_SIZE];
  memset(buf, 0, sizeof(buf));
  memcpy(buf, bytes.data(), bytes.size() < sizeof(buf) ? bytes.size() : sizeof(buf));
  List l(buf);
  EXPECT_FALSE(l.load(count, used));
  EXPECT_TRUE(l.damaged());
  EXPECT_EQ(0, l.count());
  for (int i = 0; i < BLOCK_BUF_SIZE; i++) ASSERT_EQ(0, buf[i]);
  char out[BLOCK_REPLY_CAP];
  l.replyStatus(out, sizeof(out));
  EXPECT_NE(nullptr, strstr(out, "damaged"));
}

TEST(BlockLoad, GoodLoads) {
  uint8_t buf[BLOCK_BUF_SIZE] = { 0x03, 'b', 'o', 'b', 0x80 | 0x03, 'e', 'v', 'e', 0x47, 1, 2, 3, 4, 5, 6, 7 };
  List l(buf);
  EXPECT_TRUE(l.load(3, 16));
  EXPECT_FALSE(l.damaged());
  EXPECT_EQ(3, l.count());
  EXPECT_EQ(16, l.used());
  uint8_t empty[BLOCK_BUF_SIZE] = { 0 };
  List e(empty);
  EXPECT_TRUE(e.load(0, 0));   // an old settings file: no rules
}

TEST(BlockLoad, EveryWayItFails) {
  expectDamaged({ 0x60 | 3, 'a', 'b', 'c' }, 1, 4);            // kind 3
  expectDamaged({ 0x80 | 0x20 | 3, 'a', 'b', 'c' }, 1, 4);     // msg with the flag
  expectDamaged({ 0x40 | 3, 1, 2, 3 }, 1, 4);                  // a one-radio key rule that isn't 7 bytes
  expectDamaged({ 0x03, 'a', '\n', 'c' }, 1, 4);               // a control byte in a pattern
  expectDamaged({ 0x03, 'b', 'o', 'b', 0, 0, 'x' }, 1, 4);     // bytes after the end
  expectDamaged({ 0x03, 'b', 'o', 'b' }, 2, 4);                // count differs from the saved one
  expectDamaged({ 0x03, 'b', 'o', 'b' }, 1, 5);                // length differs
  expectDamaged({ 0x03, 'b', 'o', 'b' }, 0, 0);                // rules with no count saved
  // eight 32-byte rules fill the buffer exactly and load
  std::vector<uint8_t> full(BLOCK_BUF_SIZE, 'a');
  for (int i = 0; i < 8; i++) full[i * 32] = 31;
  {
    uint8_t buf[BLOCK_BUF_SIZE];
    memcpy(buf, full.data(), BLOCK_BUF_SIZE);
    List l(buf);
    EXPECT_TRUE(l.load(8, 256));
  }
  // moved on by two bytes, the last rule claims one byte more than is left
  std::vector<uint8_t> shifted(BLOCK_BUF_SIZE, 'a');
  int pos = 0;
  shifted[pos] = 1;
  pos += 2;
  for (int i = 0; i < 7; i++) { shifted[pos] = 31; pos += 32; }
  shifted[pos] = 31;   // at 226: 226 + 32 > 256
  expectDamaged(shifted, 9, 256);
  // more than 40 rules
  std::vector<uint8_t> many;
  for (int i = 0; i < 41; i++) { many.push_back(1); many.push_back('a'); }
  expectDamaged(many, 41, 82);
}

// ---------------------------------------------------------------- the checks

TEST(BlockCheck, ChannelNameMentionMsg) {
  Store s;
  s.addName("bob", true);     // 0: user bob
  s.addName("eve*");          // 1: name eve*
  s.addMsg("*buy crypto*");   // 2
  auto ch = [&](const char* t) { return s.list.onChannel(t, (int) strlen(t)); };
  EXPECT_EQ(0, ch("Bob: hello"));
  EXPECT_EQ(0, ch("Al: hi @[BOB] how are you"));
  EXPECT_EQ(-1, ch("Al: hi @bob and Bob"));    // only the @[name] form
  EXPECT_EQ(1, ch("Evelyn: hi"));
  EXPECT_EQ(-1, ch("Al: hi @[Evelyn]"));       // a name rule without mentions
  EXPECT_EQ(2, ch("Al: Buy Crypto today"));
  EXPECT_EQ(2, ch("buy crypto, no name"));     // no name: msg rules on the whole text
  EXPECT_EQ(-1, ch("bob"));                    // no name: name rules don't apply
  EXPECT_EQ(-1, ch("Al: @[bob"));              // no ']'
  EXPECT_EQ(-1, ch("Al: hi"));
  EXPECT_EQ(5u, s.list.totalHits());   // counted
  EXPECT_EQ(2, s.list.hits(0));
}

TEST(BlockCheck, MsgRuleSeesOnlyTheTextAfterTheName) {
  Store s;
  s.addMsg("bob*");
  const char* t = "bob: hello";
  EXPECT_EQ(-1, s.list.onChannel(t, (int) strlen(t)));
}

TEST(BlockCheck, SenderKeyAndFavourites) {
  Store s;
  uint8_t key[32];
  for (int i = 0; i < 32; i++) key[i] = (uint8_t) (0xA0 + i);
  ASSERT_EQ(0, s.list.add(KIND_KEY, false, key, 7));
  ASSERT_EQ(1, s.addName("bob"));
  uint8_t other[32];
  memcpy(other, key, 32);
  other[6] ^= 1;
  EXPECT_EQ(0, s.list.onSender(key, 32, "Al", 2, true, WHAT_ADVERT));      // a key rule catches a favourite
  EXPECT_EQ(-1, s.list.onSender(other, 32, "Al", 2, false, WHAT_ADVERT));
  EXPECT_EQ(1, s.list.onSender(other, 32, "BOB", 3, false, WHAT_ADVERT));
  EXPECT_EQ(-1, s.list.onSender(other, 32, "BOB", 3, true, WHAT_ADVERT));  // name rules skip favourites
  EXPECT_EQ(1, s.list.onSender(nullptr, 0, "bob", 3, false, WHAT_DAMAGED)); // no key: name only
  uint8_t pre[2] = { 0xA0, 0xA1 };
  ASSERT_EQ(2, s.list.add(KIND_KEY, true, pre, 2));
  s.list.remove(0);
  EXPECT_EQ(1, s.list.onSender(other, 32, "x", 1, false, WHAT_DIRECT));    // the prefix rule now
  EXPECT_EQ(-1, s.list.onSender(pre, 1, "x", 1, false, WHAT_DIRECT));      // a key shorter than the rule
}

TEST(BlockCheck, ChannelParts) {
  Store s;
  s.addName("bob", true);
  s.addMsg("*spam*");
  EXPECT_EQ(0, s.list.onChannelParts("Bob", 3, "x", 1, WHAT_DAMAGED));
  EXPECT_EQ(-1, s.list.onChannelParts(nullptr, 0, "bob", 3, WHAT_DAMAGED));   // the name was lost
  EXPECT_EQ(-1, s.list.onChannelParts(nullptr, 0, "hi @[bob]", 9, WHAT_DAMAGED));   // name lost: msg rules only
  EXPECT_EQ(0, s.list.onChannelParts("Al", 2, "hi @[bob]", 9, WHAT_DAMAGED));
  EXPECT_EQ(1, s.list.onChannelParts(nullptr, 0, "more spam", 9, WHAT_DAMAGED));
}

TEST(BlockCheck, LastBlocked) {
  Store s;
  char out[BLOCK_REPLY_CAP];
  s.list.replyLast(out, sizeof(out));
  EXPECT_STREQ("> nothing blocked since the radio started", out);
  s.addName("x");
  s.addName("bob");
  s.list.onChannel("Bob: hi", 7);
  s.list.replyLast(out, sizeof(out));
  EXPECT_STREQ("> 2 name bob\nchannel: Bob", out);
  s.list.remove(0);   // renumbered
  s.list.replyLast(out, sizeof(out));
  EXPECT_STREQ("> 1 name bob\nchannel: Bob", out);
  s.list.remove(0);
  s.list.replyLast(out, sizeof(out));
  EXPECT_STREQ("> its rule was removed since\nchannel: Bob", out);
}

// ---------------------------------------------------------------- key rules

struct FakeKnown : public Known {
  struct R { uint8_t key[32]; int len; std::string name; };
  std::vector<R> rs;
  void put(std::initializer_list<uint8_t> start, int len, const char* name) {
    R r;
    memset(r.key, 0x11, sizeof(r.key));
    int i = 0;
    for (uint8_t b : start) r.key[i++] = b;
    r.len = len;
    r.name = name;
    rs.push_back(r);
  }
  int count() override { return (int) rs.size(); }
  bool get(int i, const uint8_t*& key, int& key_len, const char*& name) override {
    if (i < 0 || i >= (int) rs.size()) return false;
    key = rs[i].key;
    key_len = rs[i].len;
    name = rs[i].name.c_str();
    return true;
  }
};

TEST(BlockKey, OneMatchStoresSevenBytes) {
  Store s;
  FakeKnown k;
  k.put({ 0xA1, 0xB2 }, 32, "Bob");
  k.put({ 0xC3 }, 7, "Hill");
  std::string r = s.cmd("block key a1", &k);
  EXPECT_EQ("OK - rule 1: key a1b21111111111 (Bob)", r);
  Rule rule;
  ASSERT_TRUE(s.list.rule(0, rule));
  EXPECT_EQ(7, rule.len);
  EXPECT_FALSE(rule.flag);
  EXPECT_EQ("> already blocked: 1 key a1b21111111111", s.cmd("block key A1B2", &k));
}

TEST(BlockKey, AContactAlsoHeardIsOneRadio) {
  Store s;
  FakeKnown k;
  k.put({ 0xA1, 0xB2 }, 32, "Bob");   // a contact
  k.put({ 0xA1, 0xB2 }, 7, "Bob");    // and its advert, heard lately
  EXPECT_EQ("OK - rule 1: key a1b21111111111 (Bob)", s.cmd("block key a1", &k));
}

TEST(BlockKey, SeveralRefused) {
  Store s;
  FakeKnown k;
  k.put({ 0xA1, 0xB2 }, 32, "Bob");
  k.put({ 0xA1, 0xFF }, 7, "Hill\nTop");
  k.put({ 0xA1, 0xB2 }, 7, "Bob");   // Bob's advert too: listed once
  std::string r = s.cmd("block key a1", &k);
  EXPECT_EQ("Error: 2 known radios start with a1. Type more of the key:\na1b21111111111 Bob\na1ff1111111111 Hill?Top", r);
  EXPECT_EQ(0, s.list.count());
  EXPECT_EQ("OK - rule 1: key a1ff1111111111 (Hill?Top)", s.cmd("block key a1ff", &k));
}

TEST(BlockKey, LongerThanSevenComparedToWhatIsKnown) {
  Store s;
  FakeKnown k;
  k.put({ 0xA1, 0xB2 }, 7, "Heard");   // only 7 bytes known: an 8-byte prefix is compared on 7
  EXPECT_EQ("OK - rule 1: key a1b21111111111 (Heard)", s.cmd("block key a1b2111111111199", &k));
}

TEST(BlockKey, NoMatch) {
  Store s;
  FakeKnown k;
  EXPECT_EQ(0u, s.cmd("block key a1b2", &k).find("Error: no known radio"));
  EXPECT_EQ("OK - rule 1: key 01020304050607 (not heard yet)", s.cmd("block key 0102030405060708", &k));
}

TEST(BlockKey, PrefixRules) {
  Store s;
  FakeKnown k;
  k.put({ 0xA1, 0xB2 }, 32, "Bob");
  k.put({ 0xA1, 0xFF }, 7, "Hill");
  EXPECT_EQ("OK - rule 1: key a1* (catches 2 known radios now)", s.cmd("block key a1*", &k));
  Rule rule;
  ASSERT_TRUE(s.list.rule(0, rule));
  EXPECT_TRUE(rule.flag);
  EXPECT_EQ(1, rule.len);
  EXPECT_EQ("OK - rule 2: key cc* (catches 0 known radios now)", s.cmd("block key cc*", &k));
  std::string full(64, 'a');
  EXPECT_EQ(0u, s.cmd(("block key " + full + "*").c_str(), &k).find("Error: a whole key is one radio"));
  std::string p31(62, 'b');
  EXPECT_EQ(0u, s.cmd(("block key " + p31 + "*").c_str(), &k).find("OK - rule 3: key bbbb"));
}

TEST(BlockKey, BadHex) {
  Store s;
  EXPECT_EQ(0u, s.cmd("block key abc").find("Error"));        // odd
  EXPECT_EQ(0u, s.cmd("block key zz").find("Error"));         // not hex
  EXPECT_EQ(0u, s.cmd("block key").find("Error"));
  EXPECT_EQ(0u, s.cmd("block key *").find("Error"));
  std::string big(66, 'a');
  EXPECT_EQ(0u, s.cmd(("block key " + big).c_str()).find("Error"));
  EXPECT_EQ(0, s.list.count());
}

TEST(BlockKey, KnownListedOnceEach) {
  Store s;
  FakeKnown k;
  EXPECT_EQ("> no contacts or radios heard lately", s.cmd("get block.known", &k));
  k.put({ 0xA1, 0xB2 }, 32, "Bob");
  k.put({ 0xA1, 0xB2 }, 7, "Bob");     // its advert too: listed once, as a contact
  k.put({ 0xC3 }, 7, "Hill\nTop");
  EXPECT_EQ("> 1-2 of 2\na1b21111111111 c Bob\nc3111111111111 h Hill?Top", s.cmd("get block.known", &k));
  EXPECT_EQ("> 2-2 of 2\nc3111111111111 h Hill?Top", s.cmd("get block.known 2", &k));
  EXPECT_EQ("> no radio 3: there are 2", s.cmd("get block.known 3", &k));
  EXPECT_EQ("> 1-1 of 1\nc3111111111111 h Hill?Top", s.cmd("get block.known *hill*", &k));
  EXPECT_EQ("> 1-1 of 1\nc3111111111111 h Hill?Top", s.cmd("get block.known 1 HILL*", &k));
  EXPECT_EQ("> no known radio's name matches", s.cmd("get block.known 1 zed", &k));
  EXPECT_EQ(0u, s.cmd("get block.known 1x", &k).find("Error"));
  EXPECT_EQ(0u, s.cmd("get block.known 0", &k).find("Error"));
  for (int i = 0; i < 30; i++) {
    std::string nm(31, (char) ('a' + (i % 26)));
    k.put({ 0x10, (uint8_t) i }, 32, nm.c_str());
  }
  int start = 1, got = 0;
  for (int guard = 0; guard < 40 && start > 0; guard++) {
    Exact out(BLOCK_REPLY_CAP);
    bool changed = false;
    Seen seen;
    std::string c = "get block.known " + std::to_string(start);
    s.list.command(c.c_str(), &k, seen, out.p, BLOCK_REPLY_CAP, changed);
    ASSERT_LT(strnlen(out.p, BLOCK_REPLY_CAP), (size_t) BLOCK_REPLY_CAP);
    std::string r = out.p;
    start = -1;
    size_t pos = r.find('\n');
    while (pos != std::string::npos) {
      size_t e = r.find('\n', pos + 1);
      std::string line = r.substr(pos + 1, e == std::string::npos ? std::string::npos : e - pos - 1);
      if (line.rfind("next: get block.known ", 0) == 0) start = atoi(line.c_str() + 22);
      else got++;
      pos = e;
    }
  }
  EXPECT_EQ(32, got);
}

// ---------------------------------------------------------------- commands

TEST(BlockCmd, AddListRemove) {
  Store s;
  EXPECT_EQ("OK - rule 1: user bob*", s.cmd("block user bob*  "));
  EXPECT_EQ("OK - rule 2: name eve", s.cmd("block name  eve"));
  EXPECT_EQ("OK - rule 3: msg *buy crypto*", s.cmd("block msg *buy crypto*"));
  EXPECT_EQ("> already blocked: 1 user bob*", s.cmd("block user BOB*"));
  EXPECT_EQ("> 3 rules, 22 of 256 bytes, 0 hits", s.cmd("get block"));
  EXPECT_EQ("> 1-3 of 3\n1 0 user bob*\n2 0 name eve\n3 0 msg *buy crypto*", s.cmd("get block.list"));
  EXPECT_EQ("> 2-3 of 3\n2 0 name eve\n3 0 msg *buy crypto*", s.cmd("get block.list 2"));
  EXPECT_EQ("Error: no rule 5: there are 3", s.cmd("unblock 5"));
  EXPECT_EQ("OK - removed: name eve", s.cmd("unblock 2"));
  EXPECT_EQ("> 1 user bob*", s.cmd("block test Bobby: hi"));
  EXPECT_EQ("> 1 user bob*", s.cmd("block test bobby"));                // just a name
  EXPECT_EQ("> 2 msg *buy crypto*", s.cmd("block test buy crypto now"));  // no name: msg rules too
  EXPECT_EQ("> not blocked", s.cmd("block test Al: hi"));
  EXPECT_EQ("OK - removed 2 rules", s.cmd("unblock all"));
  EXPECT_EQ("> no rules", s.cmd("get block.list"));
}

TEST(BlockCmd, PatternChecks) {
  Store s;
  std::string p31(31, 'x'), p32(32, 'x');
  EXPECT_EQ(0u, s.cmd(("block name " + p31).c_str()).find("OK"));
  EXPECT_EQ(0u, s.cmd(("block name " + p32).c_str()).find("Error: a pattern is at most 31"));
  EXPECT_EQ(0u, s.cmd("block name a\\").find("Error: \\ must"));
  EXPECT_EQ(0u, s.cmd("block name a\\b").find("Error: \\ must"));
  EXPECT_EQ(0u, s.cmd("block name a\\*").find("OK"));
  EXPECT_EQ(0u, s.cmd("block name a\tb").find("Error: no control"));
  EXPECT_EQ(0u, s.cmd("block name ").find("Error"));
  EXPECT_EQ(0u, s.cmd("block").find("Error: use"));
  EXPECT_EQ(0u, s.cmd("block foo bar").find("Error: use"));
  EXPECT_EQ(0u, s.cmd("unblock").find("Error"));
  EXPECT_EQ(0u, s.cmd("unblock x").find("Error"));
  EXPECT_EQ(0u, s.cmd("unblock 0").find("Error"));
  EXPECT_EQ(0u, s.cmd("get block.foo").find("Error"));
  EXPECT_EQ(0u, s.cmd("get block.list x").find("Error"));
  char out[BLOCK_REPLY_CAP];
  bool changed = false;
  Seen seen;
  EXPECT_FALSE(s.list.command("blocks", nullptr, seen, out, sizeof(out), changed));
  EXPECT_FALSE(s.list.command("get blockx", nullptr, seen, out, sizeof(out), changed));
  EXPECT_FALSE(s.list.command("unblocked", nullptr, seen, out, sizeof(out), changed));
}

TEST(BlockCmd, ChangedOnlyWhenChanged) {
  Store s;
  char out[BLOCK_REPLY_CAP];
  Seen seen;
  bool changed = false;
  s.list.command("block name bob", nullptr, seen, out, sizeof(out), changed);
  EXPECT_TRUE(changed);
  changed = false;
  s.list.command("block name bob", nullptr, seen, out, sizeof(out), changed);
  EXPECT_FALSE(changed);
  s.list.command("get block.list", nullptr, seen, out, sizeof(out), changed);
  s.list.command("block test bob", nullptr, seen, out, sizeof(out), changed);
  EXPECT_FALSE(changed);
  s.list.command("unblock 1", nullptr, seen, out, sizeof(out), changed);
  EXPECT_TRUE(changed);
}

TEST(BlockCmd, Slash) {
  Store s;
  Seen seen;
  char out[BLOCK_REPLY_CAP];
  bool changed = false;
  s.list.slashChannel(false, "", seen, out, sizeof(out), changed);
  EXPECT_STREQ("> No names heard on channels since the radio started", out);
  seen.add("Bob", 3);
  seen.add("A*l", 3);
  s.list.slashChannel(false, "", seen, out, sizeof(out), changed);
  EXPECT_STREQ("> Heard lately: A*l, Bob", out);
  s.list.slashChannel(false, "a*l", seen, out, sizeof(out), changed);   // lower case: checkConsole did it
  EXPECT_TRUE(changed);
  EXPECT_STREQ("OK - blocked a*l and @[a*l] mentions, rule 1", out);
  EXPECT_EQ(0, s.list.onChannel("A*L: hi", 7));
  EXPECT_EQ(-1, s.list.onChannel("Abl: hi", 7));   // the * was escaped
  s.list.slashChannel(false, "A*L", seen, out, sizeof(out), changed);
  EXPECT_STREQ("> already blocked: A*L", out);
  s.cmd("block name bob");
  s.list.slashChannel(true, "BOB", seen, out, sizeof(out), changed);   // either case, either flag
  EXPECT_STREQ("OK - removed: name bob", out);
  s.list.slashChannel(true, "nobody", seen, out, sizeof(out), changed);
  EXPECT_EQ(0, strncmp(out, "Error: no rule for nobody", 25));
  s.list.slashChannel(true, "", seen, out, sizeof(out), changed);
  EXPECT_STREQ("Error: use /unblock <name>", out);

  uint8_t key[32];
  memset(key, 0x42, sizeof(key));
  changed = false;
  s.list.slashDirect(false, key, "Bob", out, sizeof(out), changed);
  EXPECT_TRUE(changed);
  EXPECT_EQ(0, strncmp(out, "OK - blocked Bob by key", 23));
  EXPECT_EQ(1, s.list.onSender(key, 32, "x", 1, true, WHAT_DIRECT));
  s.list.slashDirect(false, key, "Bob", out, sizeof(out), changed);
  EXPECT_STREQ("> already blocked: Bob", out);
  s.list.slashDirect(true, key, "Bob", out, sizeof(out), changed);
  EXPECT_STREQ("OK - Bob is no longer blocked by key", out);
  s.list.slashDirect(true, key, "Bob", out, sizeof(out), changed);
  EXPECT_STREQ("Error: Bob isn't blocked by key", out);
}

// ---------------------------------------------------------------- emoji
// Names and texts are UTF-8: an emoji is 3 or 4 bytes, sometimes followed by an invisible variation
// selector or a skin tone. Rules compare bytes, so the same emoji matches and a look-alike doesn't.

TEST(BlockEmoji, Matcher) {
  EXPECT_TRUE(m("🐟", "🐟"));
  EXPECT_FALSE(m("🐟", "🐠"));                 // differ in the last byte only
  EXPECT_TRUE(m("bob🐟", "BOB🐟"));            // ASCII still folds next to an emoji
  EXPECT_TRUE(m("*🐟*", "big 🐟 bob"));
  EXPECT_TRUE(m("🐟*", "🐟🐟🐟"));
  EXPECT_FALSE(m("?", "🐟"));                  // ? is one byte, the fish is four
  EXPECT_TRUE(m("????", "🐟"));
  EXPECT_TRUE(m("b*b", "b🐟b"));
  EXPECT_FALSE(m("❤", "❤️"));                  // the second has an invisible U+FE0F after it
  EXPECT_TRUE(m("❤*", "❤️"));
  EXPECT_FALSE(m("👍", "👍🏽"));                 // a skin tone is four more bytes
  EXPECT_TRUE(m("👍*", "👍🏽"));
  EXPECT_FALSE(m("🐟", "\xF0\x9F\x90"));       // three bytes of the four
}

TEST(BlockEmoji, Checks) {
  Store s;
  ASSERT_EQ(0, s.addName("🐟bob🐟", true));
  ASSERT_EQ(1, s.addMsg("*🚀*"));
  auto ch = [&](const char* t) { return s.list.onChannel(t, (int) strlen(t)); };
  EXPECT_EQ(0, ch("🐟BOB🐟: hi"));
  EXPECT_EQ(0, ch("Al: hi @[🐟Bob🐟]"));
  EXPECT_EQ(-1, ch("🐠bob🐟: hi"));
  EXPECT_EQ(-1, ch("bob: hi"));
  EXPECT_EQ(1, ch("Al: to the moon 🚀🚀"));
  EXPECT_EQ(-1, ch("🚀: hi"));                 // the rocket is the name here, not the text
  uint8_t key[32];
  memset(key, 0x11, sizeof(key));
  const char* n = "🐟bob🐟";
  EXPECT_EQ(0, s.list.onSender(key, 32, n, (int) strlen(n), false, WHAT_ADVERT));
  EXPECT_EQ(-1, s.list.onSender(key, 32, n, (int) strlen(n), true, WHAT_ADVERT));   // favourite
  EXPECT_EQ(0, s.list.onChannelParts(n, (int) strlen(n), "x", 1, WHAT_DAMAGED));
}

TEST(BlockEmoji, Commands) {
  Store s;
  EXPECT_EQ("OK - rule 1: name 🐟*", s.cmd("block name 🐟*"));
  EXPECT_EQ("OK - rule 2: msg *❤️*", s.cmd("block msg *❤️*"));
  EXPECT_EQ("> already blocked: 1 name 🐟*", s.cmd("block name 🐟*"));
  EXPECT_EQ("> 1-2 of 2\n1 0 name 🐟*\n2 0 msg *❤️*", s.cmd("get block.list"));
  EXPECT_EQ("> 1 name 🐟*", s.cmd("block test 🐟 Hank: hi"));
  EXPECT_EQ("> 2 msg *❤️*", s.cmd("block test Al: love it ❤️"));
  EXPECT_EQ("> not blocked", s.cmd("block test Al: love it ❤"));   // no variation selector
  // 31 bytes is the limit, counted in bytes: seven fish (28) and three letters fit, eight fish don't
  EXPECT_EQ(0u, s.cmd("block name 🐟🐟🐟🐟🐟🐟🐟bob").find("OK"));
  EXPECT_EQ(0u, s.cmd("block name 🐟🐟🐟🐟🐟🐟🐟🐟").find("Error: a pattern is at most 31"));
}

TEST(BlockEmoji, SlashFromAChannel) {
  Store s;
  Seen seen;
  char out[BLOCK_REPLY_CAP];
  bool changed = false;
  seen.add("Hank 🐟", (int) strlen("Hank 🐟"));
  s.list.slashChannel(false, "", seen, out, sizeof(out), changed);
  EXPECT_STREQ("> Heard lately: Hank 🐟", out);
  s.list.slashChannel(false, "hank 🐟", seen, out, sizeof(out), changed);   // as the chat lower-cased it
  EXPECT_TRUE(changed);
  EXPECT_STREQ("OK - blocked hank 🐟 and @[hank 🐟] mentions, rule 1", out);
  EXPECT_EQ(0, s.list.onChannel("Hank 🐟: hi", (int) strlen("Hank 🐟: hi")));
  EXPECT_EQ(-1, s.list.onChannel("Hank 🐠: hi", (int) strlen("Hank 🐠: hi")));
  s.list.slashChannel(true, "HANK 🐟", seen, out, sizeof(out), changed);
  EXPECT_STREQ("OK - removed: user hank 🐟", out);
}

// ---------------------------------------------------------------- the recent senders

TEST(BlockSeen, NewestFirstNoDuplicatesWholeEntries) {
  Seen s;
  s.add("a", 1);
  s.add("b", 1);
  s.add("a", 1);
  EXPECT_EQ(2, s.count());
  const char* n;
  int l;
  ASSERT_TRUE(s.get(0, n, l));
  EXPECT_EQ(std::string("a"), std::string(n, l));
  // fill with 31-byte names: 4 fit in 128 (4 x 32)
  for (int i = 0; i < 10; i++) {
    std::string name(31, (char) ('k' + i));
    s.add(name.c_str(), 31);
  }
  EXPECT_EQ(4, s.count());
  ASSERT_TRUE(s.get(0, n, l));
  EXPECT_EQ(31, l);
  EXPECT_EQ('t', n[0]);
  // a long name is cut to 31 bytes, not inside a character
  std::string longname(29, 'x');
  longname += "\xE2\x9A\x99";   // ends at byte 32
  s.add(longname.c_str(), (int) longname.size());
  ASSERT_TRUE(s.get(0, n, l));
  EXPECT_EQ(29, l);
  s.add("", 0);
  s.add(nullptr, 3);
  EXPECT_LE(s.count(), 5);
}

// ---------------------------------------------------------------- replies at exactly the cap


static void fillLongest(Store& s, Seen& seen) {
  std::string p(31, 'w');
  for (int i = 0; s.list.count() < 8; i++) {
    p[0] = (char) ('a' + i);
    p[30] = '\xE2';   // a pattern ending in a lone lead byte: shown cut
    s.list.add(KIND_NAME, i & 1, (const uint8_t*) p.c_str(), 31);
  }
  for (int i = 0; i < 6; i++) {
    std::string n(28, (char) ('A' + i));
    n[3] = '\n';
    n[4] = '\r';
    n[5] = 0x01;
    n += "\xF0\x9F\x8C";   // the first three bytes of a 4-byte emoji, so the cut lands inside it
    seen.add(n.c_str(), (int) n.size());
  }
}

TEST(BlockReplies, EveryReplyFitsTheCap) {
  Store s;
  Seen seen;
  fillLongest(s, seen);
  for (int r = 0; r < 8; r++) s.list.onChannel("aWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW: x", 36);
  const size_t cap = BLOCK_REPLY_CAP;
  std::vector<std::string> cmds = {
    "get block", "get block.list", "get block.list 2", "get block.list 8", "get block.seen", "get block.seen 3",
    "get block.last", "block test aWWWW", "block test x: y", "unblock 1", "unblock all",
  };
  for (auto& c : cmds) {
    Exact out(cap);
    bool changed = false;
    ASSERT_TRUE(s.list.command(c.c_str(), nullptr, seen, out.p, cap, changed)) << c;
    size_t n = strnlen(out.p, cap);
    ASSERT_LT(n, cap) << c;
    for (size_t i = 0; i < n; i++) {
      uint8_t ch = (uint8_t) out.p[i];
      ASSERT_TRUE(ch >= 0x20 || ch == '\n') << c << " has byte " << (int) ch;
    }
  }
}

TEST(BlockReplies, ListPagesNeverCutALine) {
  Store s;
  Seen seen;
  fillLongest(s, seen);
  int start = 1, seen_rules = 0;
  for (int guard = 0; guard < 20 && start > 0; guard++) {
    char out[BLOCK_REPLY_CAP];
    bool changed;
    std::string c = "get block.list " + std::to_string(start);
    s.list.command(c.c_str(), nullptr, seen, out, sizeof(out), changed);
    std::string r = out;
    // every rule line is whole: "<n> <hits> <word> <31 bytes or less>"
    size_t pos = r.find('\n');
    start = -1;
    while (pos != std::string::npos) {
      size_t e = r.find('\n', pos + 1);
      std::string line = r.substr(pos + 1, e == std::string::npos ? std::string::npos : e - pos - 1);
      if (line.rfind("next: get block.list ", 0) == 0) start = atoi(line.c_str() + 21);
      else { seen_rules++; EXPECT_GE(line.size(), 30u) << line; }
      pos = e;
    }
  }
  EXPECT_EQ(8, seen_rules);
  // seen names, paged the same way
  int got = 0;
  start = 1;
  for (int guard = 0; guard < 20 && start > 0; guard++) {
    char out[BLOCK_REPLY_CAP];
    List::replySeen(seen, start, out, sizeof(out));
    std::string r = out;
    start = -1;
    size_t pos = r.find('\n');
    while (pos != std::string::npos) {
      size_t e = r.find('\n', pos + 1);
      std::string line = r.substr(pos + 1, e == std::string::npos ? std::string::npos : e - pos - 1);
      if (line.rfind("next: get block.seen ", 0) == 0) start = atoi(line.c_str() + 21);
      else { got++; EXPECT_EQ(28u, line.size()) << line; }   // the cut emoji dropped whole
      pos = e;
    }
  }
  EXPECT_EQ(seen.count(), got);
}

TEST(BlockReplies, KeyRepliesFit) {
  Store s;
  FakeKnown k;
  for (int i = 0; i < 12; i++) {
    std::string nm(31, (char) ('a' + i));
    nm[10] = '\n';
    k.put({ 0xAB, (uint8_t) i }, 32, nm.c_str());
  }
  const size_t cap = BLOCK_REPLY_CAP;
  Seen seen;
  for (const char* c : { "block key ab", "block key ab00", "block key ab*", "block key 0102030405060708090a",
                         "get block.list" }) {
    Exact out(cap);
    bool changed = false;
    s.list.command(c, &k, seen, out.p, cap, changed);
    ASSERT_LT(strnlen(out.p, cap), cap) << c;
  }
  // the slash replies with the longest names
  Exact out(cap);
  bool changed = false;
  std::string longname(31, 'Z');
  s.list.slashChannel(false, longname.c_str(), seen, out.p, cap, changed);
  ASSERT_LT(strnlen(out.p, cap), cap);
  s.list.slashChannel(false, "", seen, out.p, cap, changed);
  ASSERT_LT(strnlen(out.p, cap), cap);
  uint8_t key[32] = { 1 };
  s.list.slashDirect(false, key, longname.c_str(), out.p, cap, changed);
  ASSERT_LT(strnlen(out.p, cap), cap);
}

TEST(BlockReplies, SmallCapsAreSafe) {
  Store s;
  Seen seen;
  fillLongest(s, seen);
  for (size_t cap = 1; cap < 40; cap++) {
    Exact out(cap);
    bool changed = false;
    s.list.command("get block.list", nullptr, seen, out.p, cap, changed);
    ASSERT_LT(strnlen(out.p, cap), cap);
    s.list.command("get block.seen", nullptr, seen, out.p, cap, changed);
    ASSERT_LT(strnlen(out.p, cap), cap);
    s.list.command("get block.last", nullptr, seen, out.p, cap, changed);
    ASSERT_LT(strnlen(out.p, cap), cap);
  }
}

int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
