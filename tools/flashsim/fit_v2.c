// littlefs 2.11 fit check for the companion contacts filesystem (ExtraFS) with 4 KB blocks: can /contacts3
// be rewritten (the old copy stays until close)? usage: fit_v2 <fs KB> <contacts> <advert blobs> <channels>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lfs.h"
static uint8_t* fl; static int nb;
static int rd(const struct lfs_config*c,lfs_block_t b,lfs_off_t o,void*buf,lfs_size_t s){memcpy(buf,fl+b*4096+o,s);return 0;}
static int pr(const struct lfs_config*c,lfs_block_t b,lfs_off_t o,const void*buf,lfs_size_t s){memcpy(fl+b*4096+o,buf,s);return 0;}
static int er(const struct lfs_config*c,lfs_block_t b){memset(fl+b*4096,0xff,4096);return 0;}
static int sy(const struct lfs_config*c){return 0;}
static lfs_t l;
static int wr(const char*n,int len){static uint8_t b[256];memset(b,0x5a,256);lfs_file_t f;int e=lfs_file_open(&l,&f,n,LFS_O_WRONLY|LFS_O_CREAT|LFS_O_TRUNC);if(e)return e;int left=len,err=0;while(left>0){int k=left>256?256:left;int r=lfs_file_write(&l,&f,b,k);if(r<0){err=r;break;}left-=k;}int c=lfs_file_close(&l,&f);return err?err:c;}
int main(int argc,char**argv){int kb=atoi(argv[1]),nc=atoi(argv[2]),blobs=atoi(argv[3]),nch=atoi(argv[4]);nb=kb/4;fl=malloc(nb*4096);memset(fl,0xff,nb*4096);
struct lfs_config c={0};c.read=rd;c.prog=pr;c.erase=er;c.sync=sy;c.read_size=c.prog_size=4;c.block_size=4096;c.block_count=nb;c.cache_size=256;c.lookahead_size=16;c.block_cycles=500;
lfs_format(&l,&c);lfs_mount(&l,&c);int br=4+7+1+(2+32+32+4+64+32);
int e1=wr("/adv_blobs",blobs*br),e2=wr("/channels2",nch*68),e3=wr("/crypto_pol0",11+128*9+8),e4=wr("/crypto_pol1",11+128*9+8),e5=wr("/contacts3",nc*152);
printf("%d KB, %d contacts: initial write %s, used %d of %d blocks; ",kb,nc,(e1|e2|e3|e4|e5)?"NO SPACE":"ok",(int)lfs_fs_size(&l),nb);
printf("rewrite contacts in place (trunc): %s\n", wr("/contacts3",nc*152)==0?"FITS":"NO SPACE");return 0;}
