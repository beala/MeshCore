// Power-cut simulator for littlefs 2.11 (the copy in the Pico core) on the nRF52 internal filesystem
// area (28 KB = 7 pages, or -DNPAGES=n), with 4 KB blocks, one per erase page, driven DIRECTLY: no page
// cache, so a prog writes words into erased flash and an erase is a page erase. This is the driver
// version 2 would need; the core's flash cache would erase pages under it just as it does under v1.
// Power cut at every physical step; a cut tears the operation in progress:
//   prog  -> only the first half of its words land
//   erase -> the page is left half old, half 0xFF (an interrupted erase leaves undefined data)
// Then remount and check every file.
//
// usage: sim_v2 <set> <method>
//   set:    usb       a USB companion's files (measured over SWD: id 96 B, clktime 8 B, prefs.json 1075 B)
//           repeater  plus the repeater's ACL, regions, stamps and geofence
//           ble       usb plus the Bluetooth bond files in the core's /adafruit/bond_prph|bond_cntr folders
//           ble-flat  the same bonds (4 phones) as files in the root folder, no folders
//   method: remove  (firmware today: remove, then create+write)
//           trunc   (open O_TRUNC, write, close: v2 keeps the old copy until close)
//           rename  (write tmp, rename over)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include "lfs.h"

#define PAGE 4096
#ifndef NPAGES
#define NPAGES 7
#endif
static uint8_t flash[PAGE * NPAGES];
static long steps, cut_at = -1, erases[NPAGES];
static int cutting;
static jmp_buf jb;

static int dev_read(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, void* buf, lfs_size_t sz) {
  if (b >= NPAGES) return LFS_ERR_CORRUPT;
  memcpy(buf, flash + b * PAGE + off, sz); return 0;
}
static int dev_prog(const struct lfs_config* c, lfs_block_t b, lfs_off_t off, const void* buf, lfs_size_t sz) {
  const uint8_t* s = buf; uint8_t* d = flash + b * PAGE + off;
  lfs_size_t n = sz;
  if (cutting && steps == cut_at) n = (sz / 2) & ~3u;            // torn write
  for (lfs_size_t i = 0; i < n; i++) d[i] &= s[i];               // NOR: only clears bits
  if (cutting && steps == cut_at) longjmp(jb, 1);
  steps++; return 0;
}
static int dev_erase(const struct lfs_config* c, lfs_block_t b) {
  if (cutting && steps == cut_at) { memset(flash + b * PAGE + PAGE / 2, 0xFF, PAGE / 2); longjmp(jb, 1); }
  memset(flash + b * PAGE, 0xFF, PAGE);
  if (!cutting) erases[b]++;
  steps++; return 0;
}
static int dev_sync(const struct lfs_config* c) { return 0; }

static struct lfs_config cfg;
static lfs_t lfs;
static uint8_t rbuf[PAGE], pbuf[PAGE], lbuf[16];

static void setup_cfg(void) {
  memset(&cfg, 0, sizeof cfg);
  cfg.read = dev_read; cfg.prog = dev_prog; cfg.erase = dev_erase; cfg.sync = dev_sync;
  cfg.read_size = 4; cfg.prog_size = 4;          // nRF52 writes 32-bit words
  cfg.block_size = PAGE; cfg.block_count = NPAGES;
  cfg.cache_size = 256; cfg.lookahead_size = 16; cfg.block_cycles = 500;
  cfg.read_buffer = NULL; cfg.prog_buffer = NULL; cfg.lookahead_buffer = NULL;
}

// ---- file sets ----
typedef struct { const char* name; int size; int changes; } F;   // changes: rewritten by the workload
static F usb[] = { {"/_main.id",96,0}, {"/clktime",8,1}, {"/prefs.json",1075,1}, {0} };
static F rep[] = { {"/_main.id",96,0}, {"/clktime",8,1}, {"/prefs.json",1075,1}, {"/s_contacts",330,0},
                   {"/regions2",200,0}, {"/s_stamps",36,1}, {"/geofence",50,0}, {0} };
static F ble[] = { {"/_main.id",96,0}, {"/clktime",8,1}, {"/prefs.json",1075,1},
                   {"/adafruit/bond_prph/A1B2C3D4E5F6",130,0}, {"/adafruit/bond_prph/0102030405AA",130,1}, {0} };
static const char* ble_dirs[] = { "/adafruit", "/adafruit/bond_prph", "/adafruit/bond_cntr", 0 };
static F ble_flat[] = { {"/_main.id",96,0}, {"/clktime",8,1}, {"/prefs.json",1075,1},
                        {"/bp_A1B2C3D4E5F6",130,0}, {"/bp_0102030405AA",130,1}, {"/bp_77665544AABB",130,0}, {"/bp_1122334455CC",130,0}, {0} };
static F* set; static const char** dirs; static const char* method;

static void content(uint8_t* buf, const char* name, int size, int ver) {
  uint32_t h = 2166136261u; for (const char* p = name; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
  for (int i = 0; i < size; i++) { h = h * 1103515245u + 12345u + ver; buf[i] = (uint8_t)(h >> 16); }
  if (size >= 4) memcpy(buf, &ver, 4);
}
static int wfile(const char* name, const uint8_t* buf, int size, int flags) {
  lfs_file_t f;
  int e = lfs_file_open(&lfs, &f, name, flags); if (e) return e;
  int w = lfs_file_write(&lfs, &f, buf, size);
  int c = lfs_file_close(&lfs, &f);
  return w < 0 ? w : c;
}
static int save(const F* f, int ver) {
  uint8_t buf[4096]; content(buf, f->name, f->size, ver);
  if (!strcmp(method, "remove")) {
    lfs_remove(&lfs, f->name);
    return wfile(f->name, buf, f->size, LFS_O_WRONLY | LFS_O_CREAT);
  } else if (!strcmp(method, "trunc")) {
    return wfile(f->name, buf, f->size, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC);
  } else {
    char tmp[64]; snprintf(tmp, sizeof tmp, "%s.new", f->name);
    lfs_remove(&lfs, tmp);
    int e = wfile(tmp, buf, f->size, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC);
    return e ? e : lfs_rename(&lfs, tmp, f->name);
  }
}

#define ROUNDS 30
static int workload(void) {   // each round: every changing file saved once
  for (int r = 1; r <= ROUNDS; r++)
    for (F* f = set; f->name; f++) if (f->changes) { int e = save(f, r); if (e) return e; }
  return 0;
}

enum { OK, FILE_BAD, FILE_MISSING, UNTOUCHED_BAD, MOUNT_FAIL, NR };
static const char* rn[NR] = { "all files fine (old or new copy)", "a saved file damaged", "a saved file missing",
                              "a file that was not being saved lost/damaged", "mount failed -> FORMAT" };
static int check(void) {
  memset(&lfs, 0, sizeof lfs);
  if (lfs_mount(&lfs, &cfg)) return MOUNT_FAIL;
  int res = OK;
  for (F* f = set; f->name; f++) {
    lfs_file_t fh; uint8_t buf[4096], ref[4096];
    if (lfs_file_open(&lfs, &fh, f->name, LFS_O_RDONLY)) { int r = f->changes ? FILE_MISSING : UNTOUCHED_BAD; if (r > res) res = r; continue; }
    int n = lfs_file_read(&lfs, &fh, buf, sizeof buf); lfs_file_close(&lfs, &fh);
    int ver = -1; if (n >= 4) memcpy(&ver, buf, 4);
    int good = 0;
    if (n == f->size && ver >= 0 && ver <= ROUNDS) { content(ref, f->name, f->size, ver); good = !memcmp(buf, ref, n); }
    if (n == f->size && f->size < 4) good = 1;
    if (!good) { int r = f->changes ? FILE_BAD : UNTOUCHED_BAD; if (r > res) res = r; }
  }
  lfs_unmount(&lfs);
  return res;
}

int main(int argc, char** argv) {
  const char* s = argc > 1 ? argv[1] : "usb"; method = argc > 2 ? argv[2] : "rename";
  set = !strcmp(s, "repeater") ? rep : !strcmp(s, "ble") ? ble : !strcmp(s, "ble-flat") ? ble_flat : usb;
  dirs = !strcmp(s, "ble") ? ble_dirs : NULL;
  setup_cfg();
  memset(flash, 0xFF, sizeof flash); cutting = 0;
  if (lfs_format(&lfs, &cfg) || lfs_mount(&lfs, &cfg)) { printf("format/mount failed\n"); return 1; }
  if (dirs) for (const char** d = dirs; *d; d++) { int e = lfs_mkdir(&lfs, *d); if (e) { printf("v2 %s, save by %s: mkdir %s -> error %d (no space)\n", s, method, *d, e); return 0; } }
  for (F* f = set; f->name; f++) { uint8_t b[4096]; content(b, f->name, f->size, 0);
    int e = wfile(f->name, b, f->size, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC);
    if (e) { printf("v2 %s, save by %s: writing %s -> error %d (no space)\n", s, method, f->name, e); return 0; } }
  lfs_ssize_t used = lfs_fs_size(&lfs);
  lfs_unmount(&lfs);
  static uint8_t base[sizeof flash]; memcpy(base, flash, sizeof flash);

  steps = 0; memset(erases, 0, sizeof erases); lfs_mount(&lfs, &cfg);
  int werr = workload(); lfs_unmount(&lfs);
  long total = steps;
  if (werr) { printf("v2 %s, save by %s: workload error %d (no space while saving)\n", s, method, werr); return 0; }

  int count[NR] = {0};
  for (long n = 0; n < total; n++) {
    memcpy(flash, base, sizeof flash); memset(&lfs, 0, sizeof lfs);
    steps = 0; cut_at = n; cutting = 1;
    if (!setjmp(jb)) { lfs_mount(&lfs, &cfg); workload(); lfs_unmount(&lfs); }
    cutting = 0;
    count[check()]++;
  }
  printf("v2 %s, save by %s: %ld blocks of %d used at rest, %ld cut points over %d rounds\n", s, method, (long)used, NPAGES, total, ROUNDS);
  for (int r = 0; r < NR; r++) if (count[r]) printf("   %-45s %5d (%.1f%%)\n", rn[r], count[r], 100.0 * count[r] / total);
  long te = 0; printf("   page erases:"); for (int i = 0; i < NPAGES; i++) { printf(" %ld", erases[i]); te += erases[i]; }
  printf("  (%ld total for %d rounds)\n", te, ROUNDS);
  return 0;
}
