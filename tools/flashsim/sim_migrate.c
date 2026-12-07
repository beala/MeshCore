// Power cuts during the in-place littlefs 1 -> 2 upgrade of InternalFS that upstream PR #2964's framework
// does at boot (InternalFileSystem::begin: mount v2; if that fails, lfs_migrate; if that fails, erase and
// format). Built against the PR's littlefs with -DLFS_MIGRATE.
//
// usage: sim_migrate <v1 image, 28 KB> <cache|ideal|journal>
//   cache    128 B blocks through the core's 4 KB page cache, as the PR runs it
//   ideal    flash that erases 128 B at a time
//   journal  the page cache with the spare-page journal under it (see sim_v1.c)
// Cuts are torn. After each cut the radio boots again (no cut) through the same begin() logic.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include "lfs.h"

#define PAGE 4096
#ifndef BS
#define BS 128     // block size: 128 = InternalFS; 4096 with NB 16 = a QSPI-like filesystem (use ideal)
#endif
#ifndef NB
#define NB 224
#endif
#define NP (BS * NB / PAGE)
#define SPARE (PAGE * NP)
#define TLOG (PAGE * (NP + 1))
static uint8_t flash[PAGE * (NP + 2)];
static long steps, cut_at = -1;
static int cutting, mode;   // 0 cache, 1 ideal, 2 journal
static jmp_buf jb;
static int cut_now(void) { return cutting && steps == cut_at; }
static void phys_erase(uint32_t a, uint32_t len) { if (cut_now()) { memset(flash + a, 0xFF, len / 2); longjmp(jb, 1); } memset(flash + a, 0xFF, len); steps++; }
static void phys_prog(uint32_t a, const uint8_t* s, uint32_t len) {
  uint32_t n = cut_now() ? (len / 2) & ~3u : len;
  for (uint32_t i = 0; i < n; i++) flash[a + i] &= s[i];
  if (cut_now()) longjmp(jb, 1);
  steps++;
}
static uint32_t crc32b(const uint8_t* d, int n) { uint32_t c = ~0u; for (int i = 0; i < n; i++) { c ^= d[i]; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & -(c & 1)); } return ~c; }
#define MAGIC 0x4A524E4Cu
static int log_next(void) { for (int i = 0; i < PAGE / 16; i++) { uint32_t m; memcpy(&m, flash + TLOG + 16 * i + 8, 4); if (m == 0xFFFFFFFFu) return i; } return -1; }
static void page_write(uint32_t page, const uint8_t* buf) {
  if (mode == 2) {
    int r = log_next(); if (r < 0) { phys_erase(TLOG, PAGE); r = 0; }
    phys_erase(SPARE, PAGE); phys_prog(SPARE, buf, PAGE);
    uint32_t rec[3] = { page, crc32b(buf, PAGE), MAGIC }; phys_prog(TLOG + 16 * r, (uint8_t*)rec, 12);
    phys_erase(page, PAGE); phys_prog(page, buf, PAGE / 2); phys_prog(page + PAGE / 2, buf + PAGE / 2, PAGE / 2);
    uint32_t done = 0; phys_prog(TLOG + 16 * r + 12, (uint8_t*)&done, 4);
  } else {
    phys_erase(page, PAGE); phys_prog(page, buf, PAGE / 2); phys_prog(page + PAGE / 2, buf + PAGE / 2, PAGE / 2);
  }
}
static void journal_recover(void) {
  int r = log_next(); r = r < 0 ? PAGE / 16 - 1 : r - 1; if (r < 0) return;
  uint32_t rec[4]; memcpy(rec, flash + TLOG + 16 * r, 16);
  if (rec[2] != MAGIC || rec[3] == 0 || rec[0] >= SPARE || rec[0] % PAGE) return;
  if (crc32b(flash + SPARE, PAGE) != rec[1]) return;
  memcpy(flash + rec[0], flash + SPARE, PAGE); rec[3] = 0; memcpy(flash + TLOG + 16 * r + 12, &rec[3], 4);
}
#define INVALID 0xFFFFFFFFu
static uint32_t cache_addr = INVALID; static uint8_t cache_buf[PAGE];
static void cache_flush(void) { if (cache_addr == INVALID) return; if (memcmp(flash + cache_addr, cache_buf, PAGE)) page_write(cache_addr, cache_buf); cache_addr = INVALID; }
static void cache_write(uint32_t d, const uint8_t* s, uint32_t len) {
  while (len) { uint32_t pa = d & ~(PAGE - 1u), off = d & (PAGE - 1u), n = PAGE - off; if (n > len) n = len;
    if (pa != cache_addr) { cache_flush(); cache_addr = pa; memcpy(cache_buf, flash + pa, PAGE); }
    memcpy(cache_buf + off, s, n); s += n; len -= n; d += n; }
}
static int rd(const struct lfs_config* c, lfs_block_t b, lfs_off_t o, void* buf, lfs_size_t sz) {
  if (b >= NB) return LFS_ERR_CORRUPT; uint8_t* d = buf; uint32_t a = b * BS + o;
  for (lfs_size_t i = 0; i < sz; i++, a++) d[i] = (mode != 1 && cache_addr != INVALID && a >= cache_addr && a < cache_addr + PAGE) ? cache_buf[a - cache_addr] : flash[a];
  return 0; }
static int pr(const struct lfs_config* c, lfs_block_t b, lfs_off_t o, const void* buf, lfs_size_t sz) {
  if (mode == 1) phys_prog(b * BS + o, buf, sz); else cache_write(b * BS + o, buf, sz); return 0; }
static int er(const struct lfs_config* c, lfs_block_t b) {
  if (mode == 1) phys_erase(b * BS, BS); else { static uint8_t ff[BS]; memset(ff, 0xFF, BS); cache_write(b * BS, ff, BS); } return 0; }
static int sy(const struct lfs_config* c) { if (mode != 1) cache_flush(); return 0; }

static struct lfs_config cfg; static lfs_t lfs;
static int formatted, last_mount_err, last_migrate_err, verbose;
static int begin(void) {   // InternalFileSystem::begin() in the PR's framework
  if (mode == 2) journal_recover();
  if ((last_mount_err = lfs_mount(&lfs, &cfg)) == 0) return 0;
  if ((last_migrate_err = lfs_migrate(&lfs, &cfg)) == 0) { cache_flush(); if (lfs_mount(&lfs, &cfg) == 0) return 0; }
  cache_flush();
  memset(flash, 0xFF, PAGE * NP); cache_addr = INVALID; formatted = 1;
  lfs_format(&lfs, &cfg); cache_flush(); return lfs_mount(&lfs, &cfg);
}

#define MAXF 32
static char names[MAXF][64]; static int sizes[MAXF]; static uint8_t data[MAXF][2048]; static int nf;
static void snapshot(const char* dir) {
  lfs_dir_t d; struct lfs_info i; if (lfs_dir_open(&lfs, &d, dir)) return;
  while (lfs_dir_read(&lfs, &d, &i) > 0) {
    if (!strcmp(i.name, ".") || !strcmp(i.name, "..")) continue;
    char p[64]; snprintf(p, sizeof p, "%s%s%s", dir, strcmp(dir, "/") ? "/" : "", i.name);
    if (i.type == LFS_TYPE_DIR) { snapshot(p); continue; }
    if (nf >= MAXF || i.size > 2048) continue;
    snprintf(names[nf], 64, "%s", p); sizes[nf] = i.size;
    lfs_file_t f; lfs_file_open(&lfs, &f, p, LFS_O_RDONLY); lfs_file_read(&lfs, &f, data[nf], i.size); lfs_file_close(&lfs, &f); nf++;
  }
  lfs_dir_close(&lfs, &d);
}
static int lost_files(void) {
  int lost = 0;
  for (int k = 0; k < nf; k++) {
    lfs_file_t f; uint8_t b[2048];
    if (lfs_file_open(&lfs, &f, names[k], LFS_O_RDONLY)) { lost++; continue; }
    int n = lfs_file_read(&lfs, &f, b, sizeof b); lfs_file_close(&lfs, &f);
    if (n != sizes[k] || memcmp(b, data[k], n)) lost++;
  }
  return lost;
}

int main(int argc, char** argv) {
  if (argc < 3) { fprintf(stderr, "usage: %s <v1 image> <cache|ideal|journal>\n", argv[0]); return 2; }
  verbose = argc > 3;
  mode = !strcmp(argv[2], "ideal") ? 1 : !strcmp(argv[2], "journal") ? 2 : 0;
  static uint8_t image[PAGE * (NP + 2)]; memset(image, 0xFF, sizeof image);
  FILE* fi = fopen(argv[1], "rb"); if (!fi || fread(image, 1, PAGE * NP, fi) != PAGE * NP) { printf("can't read %s\n", argv[1]); return 1; } fclose(fi);
  cfg.read = rd; cfg.prog = pr; cfg.erase = er; cfg.sync = sy;
  cfg.read_size = cfg.prog_size = cfg.cache_size = 128; cfg.block_size = BS; cfg.block_count = NB; cfg.lookahead_size = 32; cfg.block_cycles = 512;

  memcpy(flash, image, sizeof flash); cache_addr = INVALID; steps = 0; formatted = 0;
  if (begin() || formatted) { printf("clean upgrade failed\n"); return 1; }
  long total = steps; snapshot("/"); lfs_unmount(&lfs);
  int orig_bad = 0;   // mkimg_v1 fills file n with bytes (i*7 + strlen(n)): check the clean switch kept them
  if (strstr(argv[1], "repeater_v1")) for (int k = 0; k < nf; k++) for (int i = 0; i < sizes[k]; i++)
    if (data[k][i] != (uint8_t)(i * 7 + strlen(names[k]))) { orig_bad++; break; }
  if (getenv("DUMP_V2")) { FILE* fo = fopen(getenv("DUMP_V2"), "wb"); fwrite(flash, 1, PAGE * NP, fo); fclose(fo); }
  if (orig_bad) printf("   clean switch changed %d files\n", orig_bad);
  printf("upgrade of %s (%s): %d files, %ld cut points\n", argv[1], argv[2], nf, total);

  long ok = 0, fmt = 0, lost = 0, refmt = 0;
  for (long n = 0; n < total; n++) {
    memcpy(flash, image, sizeof flash); cache_addr = INVALID; memset(&lfs, 0, sizeof lfs); formatted = 0;
    steps = 0; cut_at = n; cutting = 1;
    if (!setjmp(jb)) begin();
    cutting = 0; cache_addr = INVALID; memset(&lfs, 0, sizeof lfs);
    last_mount_err = last_migrate_err = 0;
    int b = begin();
    if (verbose) printf("   cut %2ld: second boot mount %d, migrate %d%s\n", n, last_mount_err, last_migrate_err, formatted ? " -> format" : "");
    if (b) { fmt++; continue; }
    int l = lost_files(); lfs_unmount(&lfs);
    if (formatted) { fmt++; continue; }
    if (l) lost++; else ok++;
    (void)refmt;
  }
  printf("   every file kept          %5ld (%.1f%%)\n", ok, 100.0 * ok / total);
  if (lost) printf("   some files lost/damaged  %5ld (%.1f%%)\n", lost, 100.0 * lost / total);
  if (fmt) printf("   FORMAT at the next boot  %5ld (%.1f%%)  key, settings and bonds gone\n", fmt, 100.0 * fmt / total);
  return 0;
}
