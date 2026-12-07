// Power-cut simulator for the design in upstream PR #2964 ("LFSv2 + Chunked Contacts", oltaco), built
// against that PR's littlefs 2.11 (oltaco/Adafruit_nRF52_Arduino#lfs2-testing). Cuts are torn: a cut
// leaves the program operation in progress half done, or the erase in progress half done.
//
// usage: sim_pr2964 <extrafs|internal|repeater>
//   extrafs   companion ExtraFS (100 KB at 0xD4000) as the PR formats it: 4 KB blocks, written directly
//             (CustomLFS2: fal_sub_program in pieces of up to 2 KB, fal_erase per page; read/prog 64,
//             cache 2048, lookahead 32, block_cycles 512). Holds identity, prefs, channels, crypto
//             policies, 40 advert records and 14 contact chunks of 25 (350 contacts). Each round: one
//             advert record rewritten in place, one chunk saved (tmp + rename); every 4th round prefs too.
//   internal  companion InternalFS (28 KB at 0xED000) as the PR leaves it: littlefs 2 with 128 B blocks
//             through the core's 4 KB page cache. Holds the identity backup and the Bluetooth bond
//             folders; each round rewrites a bond file the way bonding.cpp does (remove, then write).
//   repeater  a repeater's InternalFS under the PR: the same 128 B blocks through the page cache; the PR
//             doesn't change CommonCLI, so prefs.json is still saved by remove, then write.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include "lfs.h"

#define PAGE 4096
static int npages;
static uint8_t flash[PAGE * 25];
static long steps, cut_at = -1, erases[25];
static int cutting;
static jmp_buf jb;

static int cut_now(void) { return cutting && steps == cut_at; }
static void phys_erase(uint32_t addr) {
  if (cut_now()) { memset(flash + addr, 0xFF, PAGE / 2); longjmp(jb, 1); }
  memset(flash + addr, 0xFF, PAGE);
  if (!cutting) erases[addr / PAGE]++;
  steps++;
}
static void phys_program(uint32_t addr, const uint8_t* src, uint32_t len) {
  uint32_t n = len;
  if (cut_now()) n = (len / 2) & ~3u;
  for (uint32_t i = 0; i < n; i++) flash[addr + i] &= src[i];
  if (cut_now()) longjmp(jb, 1);
  steps++;
}

// ---- ExtraFS under the PR: direct page I/O ----
static int x_read(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, void* buf, lfs_size_t sz) {
  if (b >= c->block_count) return LFS_ERR_CORRUPT; memcpy(buf, flash + b * PAGE + off, sz); return 0; }
static int x_prog(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, const void* buf, lfs_size_t sz) {
  const uint8_t* s = buf; uint32_t addr = b * PAGE + off;
  while (sz) { uint32_t n = sz > PAGE / 2 ? PAGE / 2 : sz; phys_program(addr, s, n); addr += n; s += n; sz -= n; }
  return 0; }
static int x_erase(const struct lfs_config* c, lfs_block_t b) { phys_erase(b * PAGE); return 0; }
static int x_sync(const struct lfs_config* c) { return 0; }

// ---- InternalFS under the PR: 128 B blocks through the core's page cache ----
#define INVALID 0xFFFFFFFFu
static uint32_t cache_addr = INVALID;
static uint8_t cache_buf[PAGE];
static void cache_flush(void) {
  if (cache_addr == INVALID) return;
  if (memcmp(flash + cache_addr, cache_buf, PAGE)) {
    phys_erase(cache_addr);
    phys_program(cache_addr, cache_buf, PAGE / 2);              // fal_program: two halves
    phys_program(cache_addr + PAGE / 2, cache_buf + PAGE / 2, PAGE / 2);
  }
  cache_addr = INVALID;
}
static void cache_write(uint32_t dst, const uint8_t* src, uint32_t len) {
  while (len) {
    uint32_t pa = dst & ~(PAGE - 1u), off = dst & (PAGE - 1u), n = PAGE - off;
    if (n > len) n = len;
    if (pa != cache_addr) { cache_flush(); cache_addr = pa; memcpy(cache_buf, flash + pa, PAGE); }
    memcpy(cache_buf + off, src, n); src += n; len -= n; dst += n;
  }
}
static int i_read(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, void* buf, lfs_size_t sz) {
  if (b >= c->block_count) return LFS_ERR_CORRUPT;
  uint8_t* d = buf; uint32_t a = b * 128 + off;
  for (lfs_size_t i = 0; i < sz; i++, a++)
    d[i] = (cache_addr != INVALID && a >= cache_addr && a < cache_addr + PAGE) ? cache_buf[a - cache_addr] : flash[a];
  return 0; }
static int i_prog(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, const void* buf, lfs_size_t sz) {
  cache_write(b * 128 + off, buf, sz); return 0; }
static int i_erase(const struct lfs_config* c, lfs_block_t b) {
  uint8_t ff[128]; memset(ff, 0xFF, 128); cache_write(b * 128, ff, 128); return 0; }
static int i_sync(const struct lfs_config* c) { cache_flush(); return 0; }

static struct lfs_config cfg;
static lfs_t lfs;

// ---- files ----
typedef struct { char name[40]; int size; int round_mod; } F;   // round_mod: saved every n rounds (0: never)
static F files[40]; static int nfiles;
static const char** dirs;
enum { SAVE_RENAME, SAVE_REMOVE, SAVE_RECORD };
static int ver_of[40];

static void content(uint8_t* b, const char* name, int size, int ver) {
  uint32_t h = 2166136261u; for (const char* p = name; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
  for (int i = 0; i < size; i++) { h = h * 1103515245u + 12345u + (uint32_t)ver; b[i] = (uint8_t)(h >> 16); }
  if (size >= 4) memcpy(b, &ver, 4);
}
static int wfile(const char* name, const uint8_t* b, int size) {
  lfs_file_t f; int e = lfs_file_open(&lfs, &f, name, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC); if (e) return e;
  int w = lfs_file_write(&lfs, &f, b, size); int c = lfs_file_close(&lfs, &f); return w < 0 ? w : c;
}
static int save_file(const F* f, int ver, int how) {
  static uint8_t b[8192]; content(b, f->name, f->size, ver);
  if (how == SAVE_REMOVE) { lfs_remove(&lfs, f->name); return wfile(f->name, b, f->size); }
  char tmp[48]; snprintf(tmp, sizeof tmp, "%s.tmp", f->name);
  lfs_remove(&lfs, tmp);
  int e = wfile(tmp, b, f->size); if (e) return e;
  return lfs_rename(&lfs, tmp, f->name);
}
// /adv_blobs: 40 records of 178 B rewritten in place (putBlobByKey). Record r holds version v in its first 4 bytes.
#define BLOB 178
static int save_record(const char* name, int rec, int ver) {
  lfs_file_t f; uint8_t b[BLOB]; memset(b, (uint8_t)ver, BLOB); memcpy(b, &ver, 4);
  int e = lfs_file_open(&lfs, &f, name, LFS_O_RDWR); if (e) return e;
  lfs_file_seek(&lfs, &f, rec * BLOB, LFS_SEEK_SET); lfs_file_write(&lfs, &f, b, BLOB);
  return lfs_file_close(&lfs, &f);
}

static const char* set;
static int how_default;
#ifndef ROUNDS
#define ROUNDS 20
#endif

static int workload(void) {
  for (int r = 1; r <= ROUNDS; r++) {
    for (int i = 0; i < nfiles; i++) {
      F* f = &files[i];
      if (!strcmp(f->name, "/adv_blobs")) { int e = save_record(f->name, r % 40, r); if (e) return e; continue; }
      if (!strncmp(f->name, "/contacts3_", 11)) {   // one chunk per round, in turn
        if (atoi(f->name + 11) != r % 14) continue;
        int e = save_file(f, r, SAVE_RENAME); if (e) return e; continue;
      }
      if (f->round_mod && r % f->round_mod == 0) { int e = save_file(f, r, how_default); if (e) return e; }
    }
  }
  return 0;
}

enum { OK, CHUNK_LOST, BLOBS_BAD, SAVED_LOST, OTHER_LOST, MOUNT_FAIL, NR };
static const char* rname[NR] = { "all files fine (old or new copy)", "a contact chunk lost (25 contacts)",
  "advert records damaged", "a file being saved lost or damaged", "a file not being saved lost or damaged",
  "mount failed -> FORMAT (all lost)" };

static int check(void) {
  cache_addr = INVALID;
  memset(&lfs, 0, sizeof lfs);
  if (lfs_mount(&lfs, &cfg)) return MOUNT_FAIL;
  int res = OK;
  for (int i = 0; i < nfiles; i++) {
    F* f = &files[i]; lfs_file_t h; static uint8_t b[8192], ref[8192]; int r = OK;
    if (lfs_file_open(&lfs, &h, f->name, LFS_O_RDONLY)) r = -1;
    else {
      int n = lfs_file_read(&lfs, &h, b, sizeof b); lfs_file_close(&lfs, &h);
      if (!strcmp(f->name, "/adv_blobs")) {
        if (n != f->size) r = -1;
        else for (int k = 0; k < 40 && r == OK; k++) { int v; memcpy(&v, b + k * BLOB, 4);
          if (v < 0 || v > ROUNDS) { r = -1; break; }
          uint8_t e[BLOB]; memset(e, (uint8_t)v, BLOB); memcpy(e, &v, 4); if (memcmp(e, b + k * BLOB, BLOB)) r = -1; }
      } else {
        int v = 0; if (n >= 4) memcpy(&v, b, 4);
        if (n != f->size || v < 0 || v > ROUNDS) r = -1;
        else { content(ref, f->name, f->size, v); if (memcmp(b, ref, n)) r = -1; }
      }
    }
    if (r == OK) continue;
    int kind = !strcmp(f->name, "/adv_blobs") ? BLOBS_BAD : !strncmp(f->name, "/contacts3_", 11) ? CHUNK_LOST
             : f->round_mod ? SAVED_LOST : OTHER_LOST;
    if (kind > res) res = kind;
  }
  lfs_unmount(&lfs);
  return res;
}

static void add(const char* name, int size, int mod) { F* f = &files[nfiles++]; snprintf(f->name, sizeof f->name, "%s", name); f->size = size; f->round_mod = mod; }

int main(int argc, char** argv) {
  set = argc > 1 ? argv[1] : "extrafs";
  memset(&cfg, 0, sizeof cfg);
  static const char* bond_dirs[] = { "/adafruit", "/adafruit/bond_prph", "/adafruit/bond_cntr", 0 };
  if (!strcmp(set, "extrafs")) {
    npages = 25;
    cfg.read = x_read; cfg.prog = x_prog; cfg.erase = x_erase; cfg.sync = x_sync;
    cfg.read_size = 64; cfg.prog_size = 64; cfg.cache_size = 2048; cfg.lookahead_size = 32; cfg.block_cycles = 512;
    cfg.block_size = PAGE; cfg.block_count = 25;
    add("/_main.id", 96, 0); add("/prefs.json", 1075, 4); add("/channels2", 2720, 0);
    add("/crypto_pol0", 1171, 0); add("/crypto_pol1", 1171, 0); add("/adv_blobs", 40 * BLOB, 0);
    for (int c = 0; c < 14; c++) { char n[24]; snprintf(n, sizeof n, "/contacts3_%02d", c); add(n, 68 + 25 * 152, 0); }
    how_default = SAVE_RENAME;
  } else {
    npages = 7;
    cfg.read = i_read; cfg.prog = i_prog; cfg.erase = i_erase; cfg.sync = i_sync;
    cfg.read_size = 128; cfg.prog_size = 128; cfg.cache_size = 128; cfg.lookahead_size = 32; cfg.block_cycles = 512;
    cfg.block_size = 128; cfg.block_count = 224;
    add("/_main.id", 96, 0);
    if (!strcmp(set, "internal")) {
      dirs = bond_dirs;
      add("/adafruit/bond_prph/A1B2C3D4E5F6", 130, 0); add("/adafruit/bond_prph/0102030405AA", 130, 1);
      how_default = SAVE_REMOVE;   // bond_save_keys: remove, then write
    } else {
      add("/prefs.json", 1075, 1); add("/s_contacts", 330, 0); add("/regions2", 200, 0); add("/clktime", 8, 4);
      how_default = SAVE_REMOVE;   // CommonCLI::savePrefs, unchanged by the PR
    }
  }

  memset(flash, 0xFF, sizeof flash);
  if (lfs_format(&lfs, &cfg) || lfs_mount(&lfs, &cfg)) { printf("format failed\n"); return 1; }
  if (dirs) for (const char** d = dirs; *d; d++) lfs_mkdir(&lfs, *d);
  for (int i = 0; i < nfiles; i++) {
    static uint8_t b[8192];
    if (!strcmp(files[i].name, "/adv_blobs")) { for (int k = 0; k < 40; k++) { memset(b + k * BLOB, 0, BLOB); } }
    else content(b, files[i].name, files[i].size, 0);
    int e = wfile(files[i].name, b, files[i].size);
    if (e) { printf("%s: writing %s -> error %d (no space)\n", set, files[i].name, e); return 0; }
  }
  lfs_ssize_t used = lfs_fs_size(&lfs);
  lfs_unmount(&lfs); cache_flush();
  static uint8_t base[sizeof flash]; memcpy(base, flash, sizeof flash);

  steps = 0; memset(erases, 0, sizeof erases);
  lfs_mount(&lfs, &cfg); int werr = workload(); lfs_unmount(&lfs); cache_flush();
  long total = steps;
  printf("PR #2964 %s: %ld of %d blocks used at rest, %ld cut points over %d rounds\n", set, (long)used, (int)cfg.block_count, total, ROUNDS);
  if (werr) { printf("   workload error %d (no space while saving)\n", werr); return 0; }

  if (argc > 2 && !strcmp(argv[2], "chain")) {
    // Three cuts at random points, one after another, each followed by a normal boot; then a full run
    // with no cut. Shows whether leftovers from cuts (temp files) fill the spare blocks.
    int trials = 400, nospc = 0, bad = 0, fine = 0; srand(1);
    for (int t = 0; t < trials; t++) {
      memcpy(flash, base, sizeof flash);
      for (int k = 0; k < 3; k++) {
        cache_addr = INVALID; memset(&lfs, 0, sizeof lfs); steps = 0; cut_at = rand() % total; cutting = 1;
        if (!setjmp(jb)) { lfs_mount(&lfs, &cfg); workload(); lfs_unmount(&lfs); cache_flush(); }
        cutting = 0;
      }
      cache_addr = INVALID; memset(&lfs, 0, sizeof lfs);
      int e = lfs_mount(&lfs, &cfg); if (!e) { e = workload(); lfs_unmount(&lfs); cache_flush(); }
      int r = check();
      if (e == LFS_ERR_NOSPC) nospc++; else if (e || r != OK) bad++; else fine++;
    }
    printf("   chained cuts (3 cuts, then a full run), %d trials: fine %d, no space %d, other failure %d\n", trials, fine, nospc, bad);
    return 0;
  }
  int count[NR] = {0};
  for (long n = 0; n < total; n++) {
    memcpy(flash, base, sizeof flash); cache_addr = INVALID; memset(&lfs, 0, sizeof lfs);
    steps = 0; cut_at = n; cutting = 1;
    if (!setjmp(jb)) { lfs_mount(&lfs, &cfg); workload(); lfs_unmount(&lfs); cache_flush(); }
    cutting = 0;
    count[check()]++;
  }
  for (int r = 0; r < NR; r++) if (count[r]) printf("   %-42s %5d (%.1f%%)\n", rname[r], count[r], 100.0 * count[r] / total);
  long te = 0; printf("   page erases:"); for (int i = 0; i < npages; i++) { printf(" %ld", erases[i]); te += erases[i]; }
  printf("  (%ld for %d rounds)\n", te, ROUNDS);
  return 0;
}
