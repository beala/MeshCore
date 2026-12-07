// Lists the files in an nRF52 InternalFS image (littlefs 1.7, 128 B blocks, 28 KB) dumped over SWD:
//   openocd ... -c init -c "dump_image internalfs.bin 0xED000 0x7000" -c exit
//   lsfs_v1 internalfs.bin
#include <stdio.h>
#include <string.h>
#include "lfs.h"
static unsigned char fl[28672];
static int rd(const struct lfs_config*c,lfs_block_t b,lfs_off_t o,void*buf,lfs_size_t s){memcpy(buf,fl+b*128+o,s);return 0;}
static int pr(const struct lfs_config*c,lfs_block_t b,lfs_off_t o,const void*buf,lfs_size_t s){return -1;}
static int er(const struct lfs_config*c,lfs_block_t b){return -1;}
static int sy(const struct lfs_config*c){return 0;}
static lfs_t l;
static void walk(const char*p){lfs_dir_t d;struct lfs_info i;if(lfs_dir_open(&l,&d,p))return;while(lfs_dir_read(&l,&d,&i)>0){if(!strcmp(i.name,".")||!strcmp(i.name,".."))continue;char q[256];snprintf(q,256,"%s%s%s",p,strcmp(p,"/")?"/":"",i.name);printf("%-40s %s %d\n",q,i.type==LFS_TYPE_DIR?"dir ":"file",(int)i.size);if(i.type==LFS_TYPE_DIR)walk(q);}lfs_dir_close(&l,&d);}
static int cnt(void*p,lfs_block_t b){(*(int*)p)++;return 0;}
int main(int argc,char**argv){FILE*f=fopen(argv[1],"rb");fread(fl,1,sizeof fl,f);fclose(f);
struct lfs_config c={0};c.read=rd;c.prog=pr;c.erase=er;c.sync=sy;c.read_size=c.prog_size=c.block_size=128;c.block_count=224;c.lookahead=128;
if(lfs_mount(&l,&c)){printf("mount failed\n");return 1;}walk("/");int n=0;lfs_traverse(&l,cnt,&n);printf("blocks used %d of 224\n",n);return 0;}
