// Makes a littlefs 1.7 InternalFS image (28 KB, 128 B blocks) holding a repeater's files, for
// sim_migrate. usage: mkimg_v1 <out.bin>
#include <stdio.h>
#include <string.h>
#include "lfs.h"
static unsigned char fl[28672];
static int rd(const struct lfs_config* c, lfs_block_t b, lfs_off_t o, void* buf, lfs_size_t s) { memcpy(buf, fl + b * 128 + o, s); return 0; }
static int pr(const struct lfs_config* c, lfs_block_t b, lfs_off_t o, const void* buf, lfs_size_t s) { memcpy(fl + b * 128 + o, buf, s); return 0; }
static int er(const struct lfs_config* c, lfs_block_t b) { memset(fl + b * 128, 0xFF, 128); return 0; }
static int sy(const struct lfs_config* c) { return 0; }
static lfs_t l;
static void mk(const char* n, int len) {
  unsigned char b[2048]; for (int i = 0; i < len; i++) b[i] = (unsigned char)(i * 7 + strlen(n));
  lfs_file_t f; lfs_file_open(&l, &f, n, LFS_O_RDWR | LFS_O_CREAT); lfs_file_write(&l, &f, b, len); lfs_file_close(&l, &f);
}
int main(int argc, char** argv) {
  struct lfs_config c = {0}; c.read = rd; c.prog = pr; c.erase = er; c.sync = sy;
  c.read_size = c.prog_size = c.block_size = 128; c.block_count = 224; c.lookahead = 128;
  memset(fl, 0xFF, sizeof fl); lfs_format(&l, &c); lfs_mount(&l, &c);
  mk("/_main.id", 96); mk("/prefs.json", 1075); mk("/s_contacts", 330); mk("/regions2", 200); mk("/clktime", 8); mk("/s_stamps", 36);
  for (int i = 0; i < 5; i++) { lfs_remove(&l, "/prefs.json"); mk("/prefs.json", 1075); }   // some history, as on a used radio
  lfs_unmount(&l);
  FILE* f = fopen(argv[1], "wb"); fwrite(fl, 1, sizeof fl, f); fclose(f); return 0;
}
