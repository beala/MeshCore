// Lfs1Reader against filesystems written by littlefs 1.7 itself (lfs1/, from the nRF52 core the
// firmware used before the switch to littlefs 2), with the InternalFS and ExtraFS geometries.
#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <map>
#include <random>
#include <string>
#include <vector>

extern "C" {
#include "lfs1/lfs.h"
void* pvPortMalloc(size_t n) { return malloc(n); }
void vPortFree(void* p) { free(p); }
}
#include "helpers/Lfs1Reader.cpp"

namespace {

struct Image {
  uint32_t bs, bc;
  std::vector<uint8_t> mem;
  lfs_t lfs;
  struct lfs_config cfg;
  Image(uint32_t block_size, uint32_t block_count) : bs(block_size), bc(block_count), mem(block_size * block_count, 0xFF) {
    memset(&cfg, 0, sizeof(cfg));
    cfg.context = this;
    cfg.read = [](const struct lfs_config* c, lfs_block_t b, lfs_off_t o, void* buf, lfs_size_t n) {
      Image* im = (Image*) c->context; memcpy(buf, &im->mem[b * im->bs + o], n); return 0; };
    cfg.prog = [](const struct lfs_config* c, lfs_block_t b, lfs_off_t o, const void* buf, lfs_size_t n) {
      Image* im = (Image*) c->context; memcpy(&im->mem[b * im->bs + o], buf, n); return 0; };
    cfg.erase = [](const struct lfs_config* c, lfs_block_t b) {
      Image* im = (Image*) c->context; memset(&im->mem[b * im->bs], 0xFF, im->bs); return 0; };
    cfg.sync = [](const struct lfs_config*) { return 0; };
    cfg.read_size = 128; cfg.prog_size = 128; cfg.block_size = bs; cfg.block_count = bc; cfg.lookahead = 128;
    EXPECT_EQ(lfs_format(&lfs, &cfg), 0);
    EXPECT_EQ(lfs_mount(&lfs, &cfg), 0);
  }
  ~Image() { lfs_unmount(&lfs); }
  int write(const std::string& path, const std::string& data, bool remove_first = true) {
    if (remove_first) lfs_remove(&lfs, path.c_str());
    lfs_file_t f;
    int e = lfs_file_open(&lfs, &f, path.c_str(), LFS_O_RDWR | LFS_O_CREAT);
    if (e) return e;
    int w = lfs_file_write(&lfs, &f, data.data(), data.size());
    lfs_file_close(&lfs, &f);
    return w < 0 ? w : 0;
  }
};

std::string readAll(Lfs1Reader& r, const std::string& path, uint32_t size, uint32_t chunk) {
  std::string out(size, 0);
  uint32_t pos = 0;
  while (pos < size) {
    int n = r.read(path.c_str(), pos, (uint8_t*) &out[pos], std::min(chunk, size - pos));
    if (n <= 0) return "<read failed>";
    pos += n;
  }
  return out;
}

std::string bytes(std::mt19937& rng, size_t n) {
  std::string s(n, 0);
  for (auto& c : s) c = (char) (rng() & 0xFF);
  return s;
}

}  // namespace

TEST(Lfs1Reader, NotAFilesystem) {
  std::vector<uint8_t> blank(128 * 224, 0xFF);
  Lfs1Reader r(blank.data(), 128, 224);
  EXPECT_FALSE(r.mount());
  Image im(128, 224);
  Lfs1Reader wrong_size(im.mem.data(), 4096, 7);   // the geometry has to match
  EXPECT_FALSE(wrong_size.mount());
}

TEST(Lfs1Reader, CompanionInternalFS) {
  Image im(128, 224);
  std::mt19937 rng(1);
  std::map<std::string, std::string> files = {
    {"/_main.id", bytes(rng, 96)}, {"/prefs.json", bytes(rng, 1075)}, {"/clktime", bytes(rng, 8)},
  };
  ASSERT_EQ(lfs_mkdir(&im.lfs, "/adafruit"), 0);
  ASSERT_EQ(lfs_mkdir(&im.lfs, "/adafruit/bond_prph"), 0);
  files["/adafruit/bond_prph/A1B2C3D4E5F6"] = bytes(rng, 130);
  for (auto& f : files) ASSERT_EQ(im.write(f.first, f.second), 0);
  for (int i = 0; i < 6; i++) { files["/prefs.json"] = bytes(rng, 1075); im.write("/prefs.json", files["/prefs.json"]); }

  Lfs1Reader r(im.mem.data(), 128, 224);
  ASSERT_TRUE(r.mount());
  for (auto& f : files) {
    Lfs1Reader::Info info;
    ASSERT_EQ(r.stat(f.first.c_str(), &info), 0) << f.first;
    EXPECT_EQ(info.type, Lfs1Reader::TYPE_REG);
    ASSERT_EQ(info.size, f.second.size()) << f.first;
    EXPECT_EQ(readAll(r, f.first, info.size, 1000), f.second) << f.first;
    EXPECT_EQ(readAll(r, f.first, info.size, 7), f.second) << f.first;   // odd reads, across blocks
  }
  Lfs1Reader::Info info;
  EXPECT_EQ(r.stat("/missing", &info), Lfs1Reader::ERR_NOENT);
  EXPECT_EQ(r.stat("/adafruit", &info), 0);
  EXPECT_EQ(info.type, Lfs1Reader::TYPE_DIR);

  std::map<std::string, uint32_t> seen;
  int n = r.list("/", [](void* ctx, const Lfs1Reader::Info& i) {
    (*(std::map<std::string, uint32_t>*) ctx)[i.name] = i.type; return true; }, &seen);
  EXPECT_EQ(n, 4);
  EXPECT_EQ(seen["adafruit"], (uint32_t) Lfs1Reader::TYPE_DIR);
  EXPECT_EQ(seen["prefs.json"], (uint32_t) Lfs1Reader::TYPE_REG);
  seen.clear();
  EXPECT_EQ(r.list("/adafruit/bond_prph", [](void* ctx, const Lfs1Reader::Info& i) {
    (*(std::map<std::string, uint32_t>*) ctx)[i.name] = i.size; return true; }, &seen), 1);
  EXPECT_EQ(seen["A1B2C3D4E5F6"], 130u);
}

TEST(Lfs1Reader, CompanionExtraFSWithFullContacts) {
  Image im(128, 800);   // 100 KB ExtraFS
  std::mt19937 rng(2);
  std::map<std::string, std::string> files = {
    {"/contacts3", bytes(rng, 350 * 152)}, {"/channels2", bytes(rng, 2720)}, {"/adv_blobs", bytes(rng, 100 * 178 / 4)},
    {"/crypto_pa", bytes(rng, 1171)}, {"/crypto_pb", bytes(rng, 1171)},
  };
  for (auto& f : files) ASSERT_EQ(im.write(f.first, f.second), 0) << f.first;
  Lfs1Reader r(im.mem.data(), 128, 800);
  ASSERT_TRUE(r.mount());
  for (auto& f : files) {
    Lfs1Reader::Info info;
    ASSERT_EQ(r.stat(f.first.c_str(), &info), 0) << f.first;
    ASSERT_EQ(info.size, f.second.size());
    EXPECT_EQ(readAll(r, f.first, info.size, 152), f.second) << f.first;
  }
}

TEST(Lfs1Reader, RandomHistories) {
  // many saves, removes and rewrites, as a radio's filesystem sees over time; then compare everything
  for (int seed = 0; seed < 40; seed++) {
    Image im(128, 224);
    std::mt19937 rng(100 + seed);
    std::map<std::string, std::string> files;
    const char* names[] = { "/_main.id", "/prefs.json", "/s_contacts", "/regions2", "/clktime", "/s_stamps", "/a", "/bb" };
    for (int step = 0; step < 60; step++) {
      std::string n = names[rng() % 8];
      if (rng() % 7 == 0 && files.count(n)) { lfs_remove(&im.lfs, n.c_str()); files.erase(n); continue; }
      std::string d = bytes(rng, rng() % 1500);
      if (im.write(n, d) == 0) files[n] = d;
    }
    Lfs1Reader r(im.mem.data(), 128, 224);
    ASSERT_TRUE(r.mount()) << seed;
    for (auto& f : files) {
      Lfs1Reader::Info info;
      ASSERT_EQ(r.stat(f.first.c_str(), &info), 0) << seed << f.first;
      ASSERT_EQ(info.size, f.second.size()) << seed << f.first;
      EXPECT_EQ(readAll(r, f.first, info.size, 300), f.second) << seed << f.first;
    }
    int n = r.list("/", [](void*, const Lfs1Reader::Info&) { return true; }, NULL);
    EXPECT_EQ(n, (int) files.size()) << seed;
  }
}

TEST(Lfs1Reader, CorruptImagesDontCrash) {
  Image im(128, 224);
  std::mt19937 rng(3);
  im.write("/prefs.json", bytes(rng, 3000));
  im.write("/_main.id", bytes(rng, 96));
  for (int t = 0; t < 300; t++) {
    std::vector<uint8_t> bad = im.mem;
    for (int k = 0; k < 20; k++) bad[rng() % bad.size()] ^= (uint8_t) (1 + rng() % 255);
    Lfs1Reader r(bad.data(), 128, 224);
    if (!r.mount()) continue;
    uint8_t buf[512];
    Lfs1Reader::Info info;
    if (r.stat("/prefs.json", &info) == 0) for (uint32_t p = 0; p < info.size; p += 512) r.read("/prefs.json", p, buf, 512);
    r.list("/", [](void*, const Lfs1Reader::Info&) { return true; }, NULL);
  }
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
