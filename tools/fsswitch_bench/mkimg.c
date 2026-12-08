// mkimg <in.bin> <out.bin> <block_count> <contacts> <blobs>: adds /contacts3 (N made-up contacts) and
// /adv_blobs to a littlefs 1 image dumped from a radio, and lists what's there. NEST=1 also adds
// /fsdir/nested.bin (300 B).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lfs.h"
void* pvPortMalloc(size_t n) { return malloc(n); }
void vPortFree(void* p) { free(p); }
static unsigned char* mem; static unsigned bs = 128;
static int rd(const struct lfs_config* c, lfs_block_t b, lfs_off_t o, void* buf, lfs_size_t n) { memcpy(buf, mem + b * bs + o, n); return 0; }
static int pr(const struct lfs_config* c, lfs_block_t b, lfs_off_t o, const void* buf, lfs_size_t n) { memcpy(mem + b * bs + o, buf, n); return 0; }
static int er(const struct lfs_config* c, lfs_block_t b) { memset(mem + b * bs, 0xFF, bs); return 0; }
static int sy(const struct lfs_config* c) { return 0; }
static unsigned rng = 12345; static unsigned r8(void) { rng = rng * 1103515245 + 12345; return (rng >> 16) & 0xFF; }
static void ls(lfs_t* l, const char* d) {
  lfs_dir_t dir; struct lfs_info info;
  if (lfs_dir_open(l, &dir, d)) return;
  while (lfs_dir_read(l, &dir, &info) > 0) {
    if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
    char p[128]; snprintf(p, sizeof p, "%s%s%s", d, strcmp(d, "/") ? "/" : "", info.name);
    if (info.type == LFS_TYPE_DIR) ls(l, p); else printf("  %s %u\n", p, info.size);
  }
  lfs_dir_close(l, &dir);
}
int main(int argc, char** argv) {
  unsigned bc = atoi(argv[3]); int nc = atoi(argv[4]), nb = atoi(argv[5]);
  mem = malloc(bs * bc);
  FILE* f = fopen(argv[1], "rb"); fread(mem, 1, bs * bc, f); fclose(f);
  struct lfs_config cfg; memset(&cfg, 0, sizeof cfg);
  cfg.read = rd; cfg.prog = pr; cfg.erase = er; cfg.sync = sy;
  cfg.read_size = 128; cfg.prog_size = 128; cfg.block_size = bs; cfg.block_count = bc; cfg.lookahead = 128;
  lfs_t l; if (lfs_mount(&l, &cfg)) { printf("mount failed\n"); return 1; }
  printf("before:\n"); ls(&l, "/");
  if (nc > 0) {
    lfs_file_t fl; lfs_remove(&l, "/contacts3");
    if (lfs_file_open(&l, &fl, "/contacts3", LFS_O_RDWR | LFS_O_CREAT)) { printf("open failed\n"); return 1; }
    for (int i = 0; i < nc; i++) {
      unsigned char rec[152]; memset(rec, 0, sizeof rec);
      for (int k = 0; k < 32; k++) rec[k] = r8();
      snprintf((char*) rec + 32, 32, "fstest contact %03d", i);
      rec[64] = 1 + (i % 3);                 // type: chat, repeater, room
      rec[65] = i % 5 == 0 ? 1 : 0;          // flags (favourite)
      unsigned plen = i % 4 == 0 ? 0xFF : r8() % 8;
      rec[71] = plen;
      unsigned ts = 1765000000u + i * 37; memcpy(rec + 72, &ts, 4);
      if (plen != 0xFF) for (unsigned k = 0; k < plen; k++) rec[76 + k] = r8();
      memcpy(rec + 140, &ts, 4);
      int lat = 40000000 + i, lon = -105000000 - i; if (i % 2) { memcpy(rec + 144, &lat, 4); memcpy(rec + 148, &lon, 4); }
      if (lfs_file_write(&l, &fl, rec, sizeof rec) != sizeof rec) { printf("write failed at %d\n", i); return 1; }
    }
    lfs_file_close(&l, &fl);
  }
  if (getenv("BOND")) {   // a Bluetooth bond file where Bluefruit keeps them
    lfs_mkdir(&l, "/adafruit"); lfs_mkdir(&l, "/adafruit/bond_prph");
    lfs_file_t fl; lfs_file_open(&l, &fl, "/adafruit/bond_prph/AABBCCDDEEFF", LFS_O_RDWR | LFS_O_CREAT);
    for (int i = 0; i < 130; i++) { unsigned char b = i; lfs_file_write(&l, &fl, &b, 1); }
    lfs_file_close(&l, &fl);
  }
  if (nb > 0) {
    lfs_file_t fl; lfs_remove(&l, "/adv_blobs");
    lfs_file_open(&l, &fl, "/adv_blobs", LFS_O_RDWR | LFS_O_CREAT);
    for (int i = 0; i < nb * 150; i++) { unsigned char b = r8(); lfs_file_write(&l, &fl, &b, 1); }
    lfs_file_close(&l, &fl);
  }
  if (getenv("NEST")) {   // NEST=1: a 300-byte file in a folder, for the switch's folder handling
    lfs_file_t fl; lfs_mkdir(&l, "/fsdir");
    if (lfs_file_open(&l, &fl, "/fsdir/nested.bin", LFS_O_RDWR | LFS_O_CREAT)) { printf("open failed\n"); return 1; }
    unsigned char b[300]; for (int i = 0; i < 300; i++) b[i] = (unsigned char) i;
    lfs_file_write(&l, &fl, b, sizeof b); lfs_file_close(&l, &fl);
  }
  printf("after:\n"); ls(&l, "/");
  lfs_unmount(&l);
  f = fopen(argv[2], "wb"); fwrite(mem, 1, bs * bc, f); fclose(f);
  return 0;
}
