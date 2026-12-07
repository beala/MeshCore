// ls2 <img> <block_count>: lists a littlefs 2 image with 4 KB blocks, with each file's first bytes
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lfs.h"
static unsigned char* mem; static const unsigned bs = 4096;
static int rd(const struct lfs_config* c, lfs_block_t b, lfs_off_t o, void* buf, lfs_size_t n) { memcpy(buf, mem + b * bs + o, n); return 0; }
static int pr(const struct lfs_config* c, lfs_block_t b, lfs_off_t o, const void* buf, lfs_size_t n) { return LFS_ERR_IO; }
static int er(const struct lfs_config* c, lfs_block_t b) { return LFS_ERR_IO; }
static int sy(const struct lfs_config* c) { return 0; }
static lfs_t l;
static void ls(const char* d) {
  lfs_dir_t dir; struct lfs_info info;
  if (lfs_dir_open(&l, &dir, d)) return;
  while (lfs_dir_read(&l, &dir, &info) > 0) {
    if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
    char p[300]; snprintf(p, sizeof p, "%s%s%s", d, strcmp(d, "/") ? "/" : "", info.name);
    if (info.type == LFS_TYPE_DIR) { printf("  %s/\n", p); ls(p); continue; }
    lfs_file_t f; unsigned char b[4] = {0};
    if (!lfs_file_open(&l, &f, p, LFS_O_RDONLY)) { lfs_file_read(&l, &f, b, 4); lfs_file_close(&l, &f); }
    printf("  %s %u [%02x %02x %02x %02x]\n", p, (unsigned) info.size, b[0], b[1], b[2], b[3]);
  }
  lfs_dir_close(&l, &dir);
}
int main(int argc, char** argv) {
  unsigned bc = atoi(argv[2]); mem = malloc(bs * bc);
  FILE* f = fopen(argv[1], "rb"); fread(mem, 1, bs * bc, f); fclose(f);
  struct lfs_config cfg; memset(&cfg, 0, sizeof cfg);
  cfg.read = rd; cfg.prog = pr; cfg.erase = er; cfg.sync = sy;
  cfg.read_size = 1; cfg.prog_size = 4; cfg.block_size = bs; cfg.block_count = bc; cfg.cache_size = bs;
  cfg.lookahead_size = 8; cfg.block_cycles = -1;
  int e = lfs_mount(&l, &cfg); if (e) { printf("mount failed %d\n", e); return 1; }
  ls("/"); return 0;
}
