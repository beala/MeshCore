#include <gtest/gtest.h>
#include <map>
#include <string>
#include <vector>
#include <cstring>
#include "helpers/KeyVault.cpp"

namespace {

// The vault's 16 KB behind a model of the nRF52 core's 4 KB page cache: writes gather in one page,
// moving to another page or flushing erases and programs it. A cut stops at the Nth erase or program,
// leaving that one half done.
struct CutFlash : KeyVault::Flash {
  static const uint32_t BASE = 0xD0000, SIZE = 0x4000, PAGE = 4096;
  std::vector<uint8_t> mem = std::vector<uint8_t>(SIZE, 0xFF);
  uint32_t cache_addr = 0xFFFFFFFF;
  uint8_t cache[PAGE];
  long ops = 0, cut_at = -1;
  bool cut = false;

  void op(uint32_t page_off, bool erase, const uint8_t* src) {
    if (cut) return;
    if (ops++ == cut_at) {   // half done, then the power goes
      if (erase) memset(&mem[page_off], 0xFF, PAGE / 2);
      else for (uint32_t i = 0; i < PAGE / 2; i++) mem[page_off + i] &= src[i];
      cut = true;
      return;
    }
    if (erase) memset(&mem[page_off], 0xFF, PAGE);
    else for (uint32_t i = 0; i < PAGE; i++) mem[page_off + i] &= src[i];
  }
  void flushPage() {
    if (cache_addr == 0xFFFFFFFF) return;
    uint32_t off = cache_addr - BASE;
    if (memcmp(&mem[off], cache, PAGE) != 0) { op(off, true, NULL); op(off, false, cache); }
    cache_addr = 0xFFFFFFFF;
  }
  const uint8_t* map(uint32_t addr) override { return &mem[addr - BASE]; }
  bool write(uint32_t addr, const void* src, uint32_t len) override {
    const uint8_t* s = (const uint8_t*) src;
    while (len) {
      uint32_t pa = addr & ~(PAGE - 1), o = addr - pa, n = PAGE - o;
      if (n > len) n = len;
      if (pa != cache_addr) { flushPage(); cache_addr = pa; memcpy(cache, &mem[pa - BASE], PAGE); }
      memcpy(cache + o, s, n);
      s += n; addr += n; len -= n;
    }
    return true;
  }
  void flush() override { flushPage(); }
};

struct MemFiles : KeyVault::Files {
  std::map<std::string, std::string> fs[2];
  std::string open_data;
  size_t pos = 0;
  bool exists(uint8_t f, const char* p) override { return fs[f].count(p) > 0; }
  int32_t open(uint8_t f, const char* p) override {
    auto it = fs[f].find(p);
    if (it == fs[f].end()) return -1;
    open_data = it->second; pos = 0;
    return (int32_t) open_data.size();
  }
  int read(uint8_t* buf, int len) override {
    int n = (int) std::min((size_t) len, open_data.size() - pos);
    memcpy(buf, open_data.data() + pos, n); pos += n; return n;
  }
  void close() override {}
  bool create(uint8_t f, const char* p, const uint8_t* d, uint32_t len) override {
    fs[f][p] = std::string((const char*) d, len); return true;
  }
};

const KeyVault::Entry LIST[] = { {0, "/_main.id"}, {0, "/prefs.json"}, {1, "/channels2"} };

void fill(MemFiles& f, char v) {
  f.fs[0]["/_main.id"] = std::string(96, v);
  f.fs[0]["/prefs.json"] = std::string(1700, (char) (v + 1));
  f.fs[1]["/channels2"] = std::string(2720, (char) (v + 2));
}

}  // namespace

TEST(KeyVault, SavesRestoresAndSkipsUnchanged) {
  CutFlash flash; KeyVault v(flash, CutFlash::BASE, 0x2000); MemFiles files;
  fill(files, 'a');
  EXPECT_EQ(v.save(files, LIST, 3), 1);
  EXPECT_EQ(v.seq(), 1u);
  EXPECT_EQ(v.save(files, LIST, 3), 0);   // unchanged: nothing written
  EXPECT_EQ(v.seq(), 1u);
  MemFiles empty;
  EXPECT_EQ(v.restoreMissing(empty), 3);
  EXPECT_EQ(empty.fs[0], files.fs[0]);
  EXPECT_EQ(empty.fs[1], files.fs[1]);
  EXPECT_EQ(v.restoreMissing(empty), 0);  // nothing missing now
}

TEST(KeyVault, OnlyMissingFilesComeBack) {
  CutFlash flash; KeyVault v(flash, CutFlash::BASE, 0x2000); MemFiles files;
  fill(files, 'a');
  v.save(files, LIST, 3);
  files.fs[0]["/prefs.json"] = "newer";   // changed since, and not saved yet: left alone
  files.fs[0].erase("/_main.id");
  EXPECT_EQ(v.restoreMissing(files), 1);
  EXPECT_EQ(files.fs[0]["/_main.id"], std::string(96, 'a'));
  EXPECT_EQ(files.fs[0]["/prefs.json"], "newer");
}

TEST(KeyVault, EmptyFilesNeverReplaceAVault) {
  CutFlash flash; KeyVault v(flash, CutFlash::BASE, 0x2000); MemFiles files, none;
  fill(files, 'a');
  v.save(files, LIST, 3);
  EXPECT_EQ(v.save(none, LIST, 3), 0);
  EXPECT_EQ(v.seq(), 1u);
}

TEST(KeyVault, WipeForgetsEverything) {
  CutFlash flash; KeyVault v(flash, CutFlash::BASE, 0x2000); MemFiles files, empty;
  fill(files, 'a');
  v.save(files, LIST, 3);
  fill(files, 'b');
  v.save(files, LIST, 3);
  v.wipe();
  EXPECT_EQ(v.seq(), 0u);
  EXPECT_EQ(v.restoreMissing(empty), 0);
  fill(files, 'c');
  EXPECT_EQ(v.save(files, LIST, 3), 1);   // starts again
}

TEST(KeyVault, FileThatDoesntFitIsLeftOut) {
  CutFlash flash; KeyVault v(flash, CutFlash::BASE, 0x2000); MemFiles files;
  fill(files, 'a');
  files.fs[1]["/channels2"] = std::string(8000, 'x');
  EXPECT_EQ(v.save(files, LIST, 3), 1);
  const uint8_t* d;
  EXPECT_EQ(v.find(0, "/_main.id", &d), 96);
  EXPECT_EQ(v.find(1, "/channels2", &d), -1);
}

TEST(KeyVault, CutAtEveryStepLeavesOldOrNewWhole) {
  // Saved 'a', then a save of 'b' cut at every erase and program: what comes back is all 'a' or all 'b'.
  long total;
  {
    CutFlash flash; KeyVault v(flash, CutFlash::BASE, 0x2000); MemFiles files;
    fill(files, 'a'); v.save(files, LIST, 3);
    fill(files, 'b'); flash.ops = 0; v.save(files, LIST, 3);
    total = flash.ops;
  }
  ASSERT_GT(total, 3);
  int olds = 0, news = 0;
  for (long n = 0; n < total; n++) {
    CutFlash flash; KeyVault v(flash, CutFlash::BASE, 0x2000); MemFiles files;
    fill(files, 'a'); v.save(files, LIST, 3);
    fill(files, 'b'); flash.ops = 0; flash.cut_at = n;
    v.save(files, LIST, 3);
    flash.cut = false; flash.cut_at = -1; flash.cache_addr = 0xFFFFFFFF;   // power back: the cache is gone
    MemFiles back;
    ASSERT_EQ(v.restoreMissing(back), 3) << "cut " << n;
    MemFiles a, b; fill(a, 'a'); fill(b, 'b');
    bool is_a = back.fs[0] == a.fs[0] && back.fs[1] == a.fs[1];
    bool is_b = back.fs[0] == b.fs[0] && back.fs[1] == b.fs[1];
    EXPECT_TRUE(is_a || is_b) << "cut " << n;
    olds += is_a; news += is_b;
  }
  EXPECT_GT(olds, 0);
}

TEST(KeyVault, CopiesTakeTurns) {
  CutFlash flash; KeyVault v(flash, CutFlash::BASE, 0x2000); MemFiles files;
  for (int i = 0; i < 5; i++) { fill(files, (char) ('a' + i)); EXPECT_EQ(v.save(files, LIST, 3), 1); }
  EXPECT_EQ(v.seq(), 5u);
  // corrupt the newest copy: the one before it is used
  uint32_t newest_copy = (5 % 2 == 1) ? 0 : 1;   // seq 1 -> copy 0, seq 2 -> copy 1, ...
  flash.mem[newest_copy * 0x2000 + 10] ^= 0xFF;
  EXPECT_EQ(v.seq(), 4u);
}

TEST(KeyVault, OneCopyStagesAndIsGoneAfterACut) {
  // the littlefs 2 switch's stage: one copy over the whole space; a cut mid-save leaves no copy, never a
  // wrong one
  long total;
  {
    CutFlash flash; KeyVault v(flash, CutFlash::BASE, CutFlash::SIZE, 1); MemFiles files;
    fill(files, 'a'); flash.ops = 0;
    EXPECT_EQ(v.save(files, LIST, 3), 1);
    total = flash.ops;
    EXPECT_EQ(v.seq(), 1u);
    fill(files, 'b');
    EXPECT_EQ(v.save(files, LIST, 3), 1);   // one copy: written over
    EXPECT_EQ(v.seq(), 2u);
    MemFiles back;
    EXPECT_EQ(v.restoreMissing(back), 3);
    EXPECT_EQ(back.fs[0]["/_main.id"], std::string(96, 'b'));
    v.wipe();
    EXPECT_EQ(v.seq(), 0u);
  }
  for (long n = 0; n < total; n++) {
    CutFlash flash; KeyVault v(flash, CutFlash::BASE, CutFlash::SIZE, 1); MemFiles files;
    fill(files, 'a'); flash.ops = 0; flash.cut_at = n;
    v.save(files, LIST, 3);
    flash.cut = false; flash.cut_at = -1; flash.cache_addr = 0xFFFFFFFF;
    MemFiles back;
    int got = v.restoreMissing(back);
    EXPECT_TRUE(got == 0 || (got == 3 && back.fs[0]["/_main.id"] == std::string(96, 'a'))) << "cut " << n;
  }
}

TEST(KeyVault, ForEachInOrderAndStops) {
  CutFlash flash; KeyVault v(flash, CutFlash::BASE, 0x2000); MemFiles files;
  fill(files, 'a');
  v.save(files, LIST, 3);
  struct Seen { std::vector<std::string> paths; std::vector<uint32_t> lens; int stop_after; };
  Seen seen = { {}, {}, 99 };
  auto fn = [](void* ctx, uint8_t fs, const char* path, const uint8_t* data, uint32_t len) {
    Seen* s = (Seen*) ctx;
    s->paths.push_back(std::to_string(fs) + path);
    s->lens.push_back(len);
    (void) data;
    return (int) s->paths.size() < s->stop_after;
  };
  EXPECT_EQ(v.forEach(fn, &seen), 3);
  EXPECT_EQ(seen.paths, (std::vector<std::string>{ "0/_main.id", "0/prefs.json", "1/channels2" }));
  EXPECT_EQ(seen.lens, (std::vector<uint32_t>{ 96, 1700, 2720 }));
  Seen two = { {}, {}, 2 };
  EXPECT_EQ(v.forEach(fn, &two), 2);
  KeyVault empty_v(flash, CutFlash::BASE + 0x4000, 0x2000);   // nothing there
  (void) empty_v;
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
