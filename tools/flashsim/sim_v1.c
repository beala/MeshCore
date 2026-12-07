// Power-cut simulator for the nRF52 internal filesystems as the firmware uses them today:
// littlefs 1.7 (the MeshCore fork of the Adafruit nRF52 core) with 128-byte blocks, on top of a model of
// the core's flash cache (libraries/InternalFileSytem/src/flash/flash_cache.c): one 4 KB page buffer,
// and a flush that ERASES THE WHOLE PAGE and then programs it again.
//
// It builds a starting image (identity, prefs.json and three other files), counts the physical flash
// steps (page erases and page programs) that SAVES saves of prefs.json take, then for every step N:
// starts again from the image, cuts the power at step N, "reboots" (cache lost, fresh mount) and checks
// every file. A failed mount is what makes InternalFileSystem::begin() format: everything lost.
//
// usage: sim_v1 [--device cache|journal|ideal|page4k] [--save remove|rename] [--order first|last] [--torn]
//   --device cache    the firmware today: 128 B blocks through the 4 KB page cache (default)
//            journal  the same, with a spare-page journal under the cache: copy the page to a spare,
//                     log (target, CRC), then erase and program the real page; boot finishes a cut copy
//            ideal    128 B blocks on flash that erases 128 B at a time (littlefs's own assumption)
//            page4k   4 KB littlefs blocks, one per erase page (control: the files don't fit)
//   --save remove     remove() then create and write, as DataStore/CommonCLI/IdentityStore do (default)
//          rename     write prefs.json.new, then rename it over prefs.json
//   --order first     prefs.json is created before the other files (default)
//           last      prefs.json is created after them (its directory entry lands in a later block)
//   --torn            a cut tears the operation in progress (half a page programmed, or an erase left
//                     half done) instead of stopping between operations
//
// Percentages are shares of the cut points during the saves, not the chance of loss per power cut.
// Not modelled: a cut during the journal's own recovery at boot.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include "lfs.h"

#define PAGE 4096
#define NPAGES 7                      // InternalFS: 0xED000..0xF4000
#define SPARE (PAGE * NPAGES)         // journal: copy page
#define TLOG (PAGE * (NPAGES + 1))    // journal: record log
static uint8_t flash[PAGE * (NPAGES + 2)];

enum { DEV_CACHE, DEV_JOURNAL, DEV_IDEAL, DEV_PAGE4K };
static int device = DEV_CACHE, save_rename = 0, prefs_last = 0, torn = 0;

// ---- physical flash, with the power cut ----
static long steps, cut_at = -1, erases[NPAGES + 2], oob;
static int cutting;
static jmp_buf cut_jmp;

static int cut_now(void) { return cutting && steps == cut_at; }
static void phys_erase(uint32_t addr, uint32_t len) {
  if (cut_now()) { if (torn) memset(flash + addr, 0xFF, len / 2); longjmp(cut_jmp, 1); }
  memset(flash + addr, 0xFF, len);
  if (!cutting && len == PAGE) erases[addr / PAGE]++;
  steps++;
}
static void phys_program(uint32_t addr, const uint8_t* buf, uint32_t len) {
  uint32_t n = len;
  if (cut_now()) n = torn ? (len / 2) & ~3u : 0;
  for (uint32_t i = 0; i < n; i++) flash[addr + i] &= buf[i];   // NOR: programming only clears bits
  if (cut_now()) longjmp(cut_jmp, 1);
  steps++;
}

// ---- spare-page journal ----
// The log page holds 16-byte records: target page, CRC of the spare page, magic, done (0 when done).
#define MAGIC 0x4A524E4Cu
static uint32_t crc32b(const uint8_t* d, int n) {
  uint32_t c = ~0u;
  for (int i = 0; i < n; i++) { c ^= d[i]; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & -(c & 1)); }
  return ~c;
}
static int log_next(void) {   // first free record, or -1 when the log page is full
  for (int i = 0; i < PAGE / 16; i++) { uint32_t m; memcpy(&m, flash + TLOG + 16 * i + 8, 4); if (m == 0xFFFFFFFFu) return i; }
  return -1;
}
static void journal_write(uint32_t page, const uint8_t* buf) {
  int r = log_next();
  if (r < 0) { phys_erase(TLOG, PAGE); r = 0; }
  phys_erase(SPARE, PAGE);
  phys_program(SPARE, buf, PAGE);
  uint32_t rec[3] = { page, crc32b(buf, PAGE), MAGIC };
  phys_program(TLOG + 16 * r, (const uint8_t*)rec, 12);
  phys_erase(page, PAGE);
  phys_program(page, buf, PAGE);
  uint32_t done = 0;
  phys_program(TLOG + 16 * r + 12, (const uint8_t*)&done, 4);
}
static void journal_recover(void) {   // at boot, before mounting
  int r = log_next();
  r = r < 0 ? PAGE / 16 - 1 : r - 1;
  if (r < 0) return;
  uint32_t rec[4]; memcpy(rec, flash + TLOG + 16 * r, 16);
  if (rec[2] != MAGIC || rec[3] == 0 || rec[0] >= SPARE || rec[0] % PAGE) return;
  if (crc32b(flash + SPARE, PAGE) != rec[1]) return;   // the copy itself was cut: the real page is untouched
  memcpy(flash + rec[0], flash + SPARE, PAGE);          // finish the copy (recovery is not cut here)
  rec[3] = 0; memcpy(flash + TLOG + 16 * r + 12, &rec[3], 4);
}

// ---- the core's flash cache ----
#define INVALID 0xFFFFFFFFu
static uint32_t cache_addr = INVALID;
static uint8_t cache_buf[PAGE];
static void cache_flush(void) {
  if (cache_addr == INVALID) return;
  if (memcmp(flash + cache_addr, cache_buf, PAGE) != 0) {   // fal_verify: skip unchanged pages
    if (device == DEV_JOURNAL) journal_write(cache_addr, cache_buf);
    else { phys_erase(cache_addr, PAGE); phys_program(cache_addr, cache_buf, PAGE); }
  }
  cache_addr = INVALID;
}
static void cache_write(uint32_t dst, const uint8_t* src, uint32_t len) {
  while (len) {
    uint32_t pa = dst & ~(PAGE - 1u), off = dst & (PAGE - 1u), n = PAGE - off;
    if (n > len) n = len;
    if (pa != cache_addr) { cache_flush(); cache_addr = pa; memcpy(cache_buf, flash + pa, PAGE); }
    memcpy(cache_buf + off, src, n);
    src += n; len -= n; dst += n;
  }
}
static void cache_read(uint8_t* dst, uint32_t addr, uint32_t len) {
  for (uint32_t i = 0; i < len; i++) {
    uint32_t a = addr + i;
    dst[i] = (cache_addr != INVALID && a >= cache_addr && a < cache_addr + PAGE) ? cache_buf[a - cache_addr] : flash[a];
  }
}

// ---- block devices ----
static int bad_block(const struct lfs_config* c, lfs_block_t b) { if (b < c->block_count) return 0; oob++; return 1; }
static int cache_rd(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, void* buf, lfs_size_t sz) {
  if (bad_block(c, b)) return LFS_ERR_CORRUPT; cache_read(buf, b * c->block_size + off, sz); return 0; }
static int cache_pr(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, const void* buf, lfs_size_t sz) {
  cache_write(b * c->block_size + off, buf, sz); return 0; }
static int cache_er(const struct lfs_config* c, lfs_block_t b) {   // the core writes 0xFF through the cache
  uint8_t ff[128]; memset(ff, 0xFF, sizeof ff); cache_write(b * c->block_size, ff, c->block_size); return 0; }
static int cache_sy(const struct lfs_config* c) { (void)c; cache_flush(); return 0; }

static int direct_rd(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, void* buf, lfs_size_t sz) {
  if (bad_block(c, b)) return LFS_ERR_CORRUPT; memcpy(buf, flash + b * c->block_size + off, sz); return 0; }
static int direct_pr(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, const void* buf, lfs_size_t sz) {
  phys_program(b * c->block_size + off, buf, sz); return 0; }
static int direct_er(const struct lfs_config* c, lfs_block_t b) { phys_erase(b * c->block_size, c->block_size); return 0; }
static int direct_sy(const struct lfs_config* c) { (void)c; return 0; }

static struct lfs_config cfg;
static lfs_t lfs;

static void setup_cfg(void) {
  memset(&cfg, 0, sizeof cfg);
  if (device == DEV_CACHE || device == DEV_JOURNAL) {
    cfg.read = cache_rd; cfg.prog = cache_pr; cfg.erase = cache_er; cfg.sync = cache_sy;
  } else {
    cfg.read = direct_rd; cfg.prog = direct_pr; cfg.erase = direct_er; cfg.sync = direct_sy;
  }
  cfg.read_size = cfg.prog_size = 128;
  cfg.block_size = device == DEV_PAGE4K ? PAGE : 128;
  cfg.block_count = PAGE * NPAGES / cfg.block_size;
  cfg.lookahead = device == DEV_PAGE4K ? 32 : 128;
}

// ---- files ----
#define PREFS_LEN 1075   // a companion's /prefs.json, measured
#define ID_LEN 96        // /_main.id
#define SAVES 40
static const char* other_name[3] = { "/s_contacts", "/regions2", "/clktime" };
static const int other_len[3] = { 2600, 600, 8 };

static void content(uint8_t* buf, const char* name, int len, int ver) {
  uint32_t h = 2166136261u;
  for (const char* p = name; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
  for (int i = 0; i < len; i++) { h = h * 1103515245u + 12345u + (uint32_t)ver; buf[i] = (uint8_t)(h >> 16); }
  if (len >= 4) memcpy(buf, &ver, 4);
}
static int write_file(const char* name, const uint8_t* data, int len) {
  lfs_file_t f;
  if (lfs_file_open(&lfs, &f, name, LFS_O_RDWR | LFS_O_CREAT) < 0) return -1;   // FILE_O_WRITE
  lfs_file_write(&lfs, &f, data, len);
  return lfs_file_close(&lfs, &f);
}
static void write_new(const char* name, int len, int ver) { uint8_t b[4096]; content(b, name, len, ver); write_file(name, b, len); }
static void save_prefs(int ver) {
  uint8_t buf[PREFS_LEN]; content(buf, "/prefs.json", PREFS_LEN, ver);
  if (!save_rename) {
    lfs_remove(&lfs, "/prefs.json");
    write_file("/prefs.json", buf, PREFS_LEN);
  } else {
    lfs_remove(&lfs, "/prefs.json.new");   // left by an earlier cut
    write_file("/prefs.json.new", buf, PREFS_LEN);
    lfs_rename(&lfs, "/prefs.json.new", "/prefs.json");   // replaces the target in place
  }
}

enum { OK, PREFS_MISSING, PREFS_BAD, OTHER_LOST, MOUNT_FAIL, NR };
static const char* result_name[NR] = { "all files fine", "prefs.json missing", "prefs.json short or damaged",
                                       "identity or another file lost", "mount failed -> FORMAT (all lost)" };

static int file_ok(const char* name, int len, int maxver, int* missing) {
  lfs_file_t f; uint8_t buf[4096], ref[4096];
  *missing = 0;
  if (lfs_file_open(&lfs, &f, name, LFS_O_RDONLY) < 0) { *missing = 1; return 0; }
  int n = lfs_file_read(&lfs, &f, buf, sizeof buf); lfs_file_close(&lfs, &f);
  if (n != len) return 0;
  int ver = 0; if (len >= 4) memcpy(&ver, buf, 4);
  if (ver < 0 || ver > maxver) return 0;
  content(ref, name, len, ver);
  return memcmp(buf, ref, len) == 0;
}
static int check(void) {
  cache_addr = INVALID;   // RAM gone
  if (device == DEV_JOURNAL) journal_recover();
  memset(&lfs, 0, sizeof lfs);
  if (lfs_mount(&lfs, &cfg)) return MOUNT_FAIL;
  int res = OK, missing;
  if (!file_ok("/_main.id", ID_LEN, 0, &missing)) res = OTHER_LOST;
  for (int i = 0; i < 3 && res == OK; i++) if (!file_ok(other_name[i], other_len[i], 0, &missing)) res = OTHER_LOST;
  if (res == OK && !file_ok("/prefs.json", PREFS_LEN, SAVES, &missing)) res = missing ? PREFS_MISSING : PREFS_BAD;
  lfs_unmount(&lfs);
  return res;
}

static int run_saves(void) {
  if (lfs_mount(&lfs, &cfg)) return -1;
  for (int v = 1; v <= SAVES; v++) save_prefs(v);
  lfs_unmount(&lfs); cache_flush();
  return 0;
}

int main(int argc, char** argv) {
  for (int i = 1; i < argc; i++) {
    const char* a = argv[i]; const char* v = i + 1 < argc ? argv[i + 1] : "";
    if (!strcmp(a, "--device")) { i++; device = !strcmp(v, "journal") ? DEV_JOURNAL : !strcmp(v, "ideal") ? DEV_IDEAL : !strcmp(v, "page4k") ? DEV_PAGE4K : DEV_CACHE; }
    else if (!strcmp(a, "--save")) { i++; save_rename = !strcmp(v, "rename"); }
    else if (!strcmp(a, "--order")) { i++; prefs_last = !strcmp(v, "last"); }
    else if (!strcmp(a, "--torn")) torn = 1;
    else { fprintf(stderr, "usage: %s [--device cache|journal|ideal|page4k] [--save remove|rename] [--order first|last] [--torn]\n", argv[0]); return 2; }
  }
  static const char* dev_name[] = { "cache (firmware today)", "cache + journal", "ideal 128 B flash", "4 KB blocks" };
  printf("v1 %s, save by %s, prefs.json %s%s\n", dev_name[device], save_rename ? "rename" : "remove+write",
         prefs_last ? "created last" : "created first", torn ? ", torn cuts" : "");
  setup_cfg();

  memset(flash, 0xFF, sizeof flash); cache_addr = INVALID; cutting = 0;
  if (lfs_format(&lfs, &cfg) || lfs_mount(&lfs, &cfg)) { printf("  format failed\n"); return 1; }
  write_new("/_main.id", ID_LEN, 0);
  if (!prefs_last) save_prefs(0);
  for (int i = 0; i < 3; i++) write_new(other_name[i], other_len[i], 0);
  if (prefs_last) save_prefs(0);
  lfs_unmount(&lfs); cache_flush();
  int missing;
  lfs_mount(&lfs, &cfg);
  if (!file_ok("/prefs.json", PREFS_LEN, 0, &missing) || !file_ok(other_name[0], other_len[0], 0, &missing)) {
    printf("  the files don't fit\n"); return 0;
  }
  lfs_unmount(&lfs);
  static uint8_t base[sizeof flash]; memcpy(base, flash, sizeof flash);

  steps = 0; memset(erases, 0, sizeof erases);
  run_saves();
  long total = steps;
  printf("  %ld cut points over %d saves of prefs.json; page erases:", total, SAVES);
  for (int i = 0; i < NPAGES; i++) printf(" %ld", erases[i]);
  if (device == DEV_JOURNAL) printf(" | spare %ld, log %ld", erases[NPAGES], erases[NPAGES + 1]);
  printf("\n");

  int count[NR] = {0};
  oob = 0;
  for (long n = 0; n < total; n++) {
    memcpy(flash, base, sizeof flash); cache_addr = INVALID; memset(&lfs, 0, sizeof lfs);
    steps = 0; cut_at = n; cutting = 1;
    if (!setjmp(cut_jmp)) run_saves();
    cutting = 0;
    count[check()]++;
  }
  for (int r = 0; r < NR; r++) if (count[r]) printf("  %-36s %5d  (%.1f%%)\n", result_name[r], count[r], 100.0 * count[r] / total);
  if (oob) printf("  (%ld reads of block 0xFFFFFFFF: on the nRF52 that is 0xECF80, garbage read as file data)\n", oob);
  return 0;
}
