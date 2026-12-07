// littlefs 1.7 fit check for the companion contacts filesystem (ExtraFS, 128 B blocks): does a second copy
// of /contacts3 fit next to everything else? usage: fit_v1 <fs bytes> <contacts> <advert blobs> <channels>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "lfs.h"
static uint8_t *fl; 
static int rd(const struct lfs_config*c,lfs_block_t b,lfs_off_t o,void*buf,lfs_size_t s){memcpy(buf,fl+b*c->block_size+o,s);return 0;}
static int pr(const struct lfs_config*c,lfs_block_t b,lfs_off_t o,const void*buf,lfs_size_t s){memcpy(fl+b*c->block_size+o,buf,s);return 0;}
static int er(const struct lfs_config*c,lfs_block_t b){memset(fl+b*c->block_size,0xff,c->block_size);return 0;}
static int sy(const struct lfs_config*c){return 0;}
static lfs_t lfs; static struct lfs_config cfg;
static int wr(const char*n,int len){static char buf[256];memset(buf,0x5a,256);lfs_file_t f;if(lfs_file_open(&lfs,&f,n,LFS_O_RDWR|LFS_O_CREAT)<0)return -1;int left=len,err=0;while(left>0){int k=left>256?256:left;int r=lfs_file_write(&lfs,&f,buf,k);if(r<0){err=r;break;}left-=k;}int c=lfs_file_close(&lfs,&f);return err?err:c;}
static int used_cb(void*p,lfs_block_t b){(*(int*)p)++;return 0;}
int main(int argc,char**argv){
  int size=atoi(argv[1]), ncont=atoi(argv[2]), blobs=atoi(argv[3]), nch=atoi(argv[4]);
  fl=malloc(size); memset(fl,0xff,size);
  cfg.read=rd;cfg.prog=pr;cfg.erase=er;cfg.sync=sy;cfg.read_size=cfg.prog_size=cfg.block_size=128;cfg.block_count=size/128;cfg.lookahead=128;
  lfs_format(&lfs,&cfg); lfs_mount(&lfs,&cfg);
  int blobrec=4+7+1+(2+32+32+4+64+32);
  printf("fs %d KB: adv_blobs %d B, channels2 %d B, contacts3 %d B\n",size/1024,blobs*blobrec,nch*68,ncont*152);
  printf("  adv_blobs %d channels2 %d contacts3 %d crypto x2 %d\n",wr("/adv_blobs",blobs*blobrec),wr("/channels2",nch*68),wr("/contacts3",ncont*152),wr("/crypto_pol0",11+128*9+8)|wr("/crypto_pol1",11+128*9+8));
  int used=0; lfs_traverse(&lfs,used_cb,&used); printf("  blocks used %d of %d (%d KB free)\n",used,cfg.block_count,(cfg.block_count-used)*128/1024);
  printf("  second copy contacts3.tmp: %s\n", wr("/contacts3.tmp",ncont*152)==0?"FITS":"NO SPACE");
  return 0;}
