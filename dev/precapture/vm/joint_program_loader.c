#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
struct result {uint8_t magic[8];uint32_t abi,bytes;uint64_t nonce;uint32_t operation,phase,attempts,completed,closed,unknown;
 int64_t status,pid,euid;uint64_t inode[2],device[2],file_bytes[2];uint8_t reserved[32];
 int64_t remount_status,readonly_status;uint32_t usr_initial_ro,restore_required,failed_file,reserved_ext;};
static uint8_t original[2][8192],wanted[2][8192];
static void check(int yes,const char *why){if(!yes){printf("PAIR_FAIL %s\n",why);fflush(stdout);exit(1);}}
static void files(const uint8_t data[2][8192]){
 const char *paths[]={"/simulation/cpapp-b.bin","/simulation/appFw.so"};
 for(unsigned i=0;i<2;i++){FILE *f=fopen(paths[i],"wb");check(f&&fwrite(data[i],1,8192,f)==8192&&!fclose(f),"fixture source files");}
}
static void matches(const uint8_t data[2][8192]){
 const char *paths[]={"/simulation/cpapp-b.bin","/simulation/appFw.so"};uint8_t b[8192];
 for(unsigned i=0;i<2;i++){FILE *f=fopen(paths[i],"rb");check(f&&fread(b,1,8192,f)==8192&&fgetc(f)==EOF&&!fclose(f)&&!memcmp(b,data[i],8192),"entire files and unrelated bytes preserved");}
}
static struct result run(unsigned id){
 char path[100];snprintf(path,sizeof(path),"/simulation/joint-%u.so",id);
 void *h=dlopen(path,RTLD_NOW|RTLD_LOCAL);check(h!=0,"load actual syscall worker");check(!dlclose(h),"worker return/unload");
 snprintf(path,sizeof(path),"/simulation/joint-result-%u.bin",id);FILE *f=fopen(path,"rb");struct result r;
 check(f&&fread(&r,1,sizeof(r),f)==sizeof(r)&&fgetc(f)==EOF&&!fclose(f),"complete worker journal");
 check(!memcmp(r.magic,"PCPAIR02",8)&&r.abi==2&&r.bytes==sizeof(r)&&r.nonce==7&&r.closed==3&&!r.remount_status&&!r.readonly_status,
    "journal identity,both program handles closed,and mount cleanup");return r;
}
int main(void){
 for(unsigned i=0;i<8192;i++){original[0][i]=i%251;original[1][i]=(i*3+7)%256;}
 memcpy(wanted,original,sizeof(wanted));memcpy(wanted[0]+100,"CPOK",4);memcpy(wanted[1]+200,"APOK",4);
 memcpy(wanted[0]+4090,"ABCDEFGHIJKLMNOP",16);memcpy(wanted[1]+6000,"PCMENUS!",8);
 files(original);struct result pre=run(0);check(!pre.status&&!pre.attempts&&pre.phase==6,"read-only native preflight");matches(original);
 struct result apply=run(1);check(!apply.status&&apply.completed==4&&apply.phase==6&&!apply.unknown,"two-program apply");matches(wanted);
 struct result inverse=run(2);check(!inverse.status&&inverse.completed==4&&inverse.phase==6&&!inverse.unknown,"exact explicit inverse");matches(original);
 struct result wrong=run(3);check(wrong.status==-116&&!wrong.attempts&&!wrong.unknown,"wrong boot refuses before writes");matches(original);
 uint8_t changed[2][8192];memcpy(changed,original,sizeof(changed));changed[1][200]^=1;files(changed);
 struct result drift=run(4);check(drift.status==-84&&!drift.attempts,"source conflict refuses both programs");matches(changed);
 files(original);struct result partial=run(5);check(partial.status==-5&&partial.attempts==1&&partial.completed==1&&partial.unknown,"injected after-write abort retains UNKNOWN");
 memcpy(changed,original,sizeof(changed));memcpy(changed[0]+100,"CPOK",4);matches(changed);
 puts("JOINT_PROGRAM_PASS real_file_syscalls=1 two_programs=1 full_readback=1 exact_inverse=1 boot_guard=1 source_conflict=1 no_auto_rollback=1");
 puts("JOINT_PROGRAM_SCOPE fixture_marker_rootfs_only_no_vfat_or_camera_write no_power_loss_claim");return 0;
}
