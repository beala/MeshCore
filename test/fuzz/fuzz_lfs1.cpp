// Fuzzes the read-only littlefs 1 reader (helpers/Lfs1Reader) that the switch to littlefs 2 reads the
// old filesystems with. Random bytes would almost never pass the folder CRCs, so the harness fixes the
// CRC of every block that looks like a folder: the reader then walks folder tails, entries and file
// skip-lists built from the input.
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <random>
#include <string>
#include "helpers/Lfs1Reader.cpp"
extern "C" {
#include "../test_lfs1reader/lfs1/lfs.h"
void* pvPortMalloc(size_t n) { return malloc(n); }
void vPortFree(void* p) { free(p); }
}

// InternalFS's geometry: 224 blocks of 128 bytes (28 KB). Seeds are real littlefs 1 images.
static const uint32_t BS = 128, BC = 224;

static int files = 0;
static bool cb(void* ctx, const Lfs1Reader::Info& info) {
  Lfs1Reader* rd = (Lfs1Reader*) ctx;
  char path[80];
  snprintf(path, sizeof(path), "/%s", info.name);
  if (info.type == Lfs1Reader::TYPE_DIR) {
    if (++files < 64) rd->list(path, cb, rd);   // a folder can name itself: stop somewhere
    return true;
  }
  uint8_t buf[300];
  for (uint32_t pos = 0; pos < info.size && pos < 4096; pos += sizeof(buf)) rd->read(path, pos, buf, sizeof(buf));
  Lfs1Reader::Info st;
  rd->stat(path, &st);
  return ++files < 256;
}

static uint8_t seed[BS * BC];
static int seedRead(const struct lfs_config*, lfs_block_t b, lfs_off_t o, void* buf, lfs_size_t n) {
  memcpy(buf, &seed[b * BS + o], n); return 0; }
static int seedProg(const struct lfs_config*, lfs_block_t b, lfs_off_t o, const void* buf, lfs_size_t n) {
  memcpy(&seed[b * BS + o], buf, n); return 0; }
static int seedErase(const struct lfs_config*, lfs_block_t b) { memset(&seed[b * BS], 0xFF, BS); return 0; }
static int seedSync(const struct lfs_config*) { return 0; }

// FUZZ_WRITE_SEEDS=<dir>: images written by littlefs 1.7 (the files a companion and a repeater keep,
// saved over and over, so folders run into tails)
extern "C" int LLVMFuzzerInitialize(int*, char***) {
  const char* dir = getenv("FUZZ_WRITE_SEEDS");
  if (!dir) return 0;
  std::mt19937 rng(5);
  for (int s = 0; s < 8; s++) {
    memset(seed, 0xFF, sizeof(seed));
    lfs_t lfs;
    struct lfs_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.read = seedRead; cfg.prog = seedProg; cfg.erase = seedErase; cfg.sync = seedSync;
    cfg.read_size = 128; cfg.prog_size = 128; cfg.block_size = BS; cfg.block_count = BC; cfg.lookahead = 128;
    if (lfs_format(&lfs, &cfg) || lfs_mount(&lfs, &cfg)) continue;
    lfs_mkdir(&lfs, "/identity");
    lfs_mkdir(&lfs, "/adafruit");
    lfs_mkdir(&lfs, "/adafruit/bond_prph");
    const char* names[] = { "/identity/_main.id", "/prefs.json", "/new_prefs", "/channels2", "/s_contacts",
                            "/adafruit/bond_prph/A1B2C3D4E5F6", "/contacts3", "/regions2", "/clktime" };
    const int sizes[] = { 96, 1075, 300, 680, 900, 130, 3000, 200, 8 };
    for (int round = 0; round < 1 + s * 2; round++) {
      for (int i = 0; i < 9; i++) {
        if ((int) (rng() % 9) > s + 2) continue;
        std::string d(sizes[i] / (1 + (s % 3)), 0);
        for (auto& c : d) c = (char) rng();
        lfs_remove(&lfs, names[i]);
        lfs_file_t f;
        if (lfs_file_open(&lfs, &f, names[i], LFS_O_RDWR | LFS_O_CREAT)) continue;
        lfs_file_write(&lfs, &f, d.data(), d.size());
        lfs_file_close(&lfs, &f);
      }
    }
    lfs_unmount(&lfs);
    char path[512];
    snprintf(path, sizeof(path), "%s/seed%d", dir, s);
    FILE* fp = fopen(path, "wb");
    if (fp) { fwrite(seed, 1, sizeof(seed), fp); fclose(fp); }
  }
  fprintf(stderr, "wrote 8 seeds to %s\n", dir);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static uint8_t img[BS * BC];
  memset(img, 0xFF, sizeof(img));
  memcpy(img, data, size < sizeof(img) ? size : sizeof(img));
  for (uint32_t b = 0; b < BC; b++) {
    uint8_t* p = img + b * BS;
    uint32_t sz = (p[4] | (p[5] << 8) | (p[6] << 16) | ((uint32_t) p[7] << 24)) & 0x7FFFFFFF;
    if (sz < 20 || sz > BS || (p[0] & 1)) continue;   // leave some blocks as they are
    uint32_t crc = lfs1_crc(0xFFFFFFFF, p, sz - 4);
    p[sz - 4] = crc; p[sz - 3] = crc >> 8; p[sz - 2] = crc >> 16; p[sz - 1] = crc >> 24;
  }
  Lfs1Reader rd(img, BS, BC);
  if (!rd.mount()) {
    // also without the superblock check: walk from a root anyway, through stat and read
    Lfs1Reader::Info st;
    rd.stat("/a", &st);
    return 0;
  }
  files = 0;
  rd.list("/", cb, &rd);
  Lfs1Reader::Info st;
  rd.stat("/identity/_main.id", &st);
  uint8_t buf[64];
  rd.read("/contacts3", 1000, buf, sizeof(buf));
  return 0;
}
