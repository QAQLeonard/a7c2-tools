/* Fixed two-program byte-window transaction. No CP request,RAM patch,
 * settings change or automatic rollback. A failed write retains diagnostics
 * and never replays either direction. Body backups belong to the host plan. */
#include "ap_linux_aarch64.h"
typedef unsigned char u8;typedef unsigned int u32;typedef unsigned long u64;typedef long i64;
static i64 sc(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e,i64 f){
 register i64 x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x8 __asm__("x8")=n;
 __asm__ volatile("svc 0":"+r"(x0):"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x8):"memory","cc");return x0;}
struct Window {u32 file,length;u64 offset;const u8 *before,*after;};
#include "pc_joint_profile.private.h"
#ifdef PC_JOINT_JOB_API
#include "native_module_job.h"
#endif
#ifndef PC_JOINT_WRITE_MASK
#define PC_JOINT_WRITE_MASK 3u
#endif
#ifndef PC_JOINT_LATCH_NEW_BOOT
#define PC_JOINT_LATCH_NEW_BOOT 0
#endif
struct Stat {u64 dev,ino;u32 mode,nlink,uid,gid;u64 rdev,pad1;i64 size;u32 blksize,pad2;u64 blocks,rest[7];};
static struct {u8 magic[8];u32 abi,bytes;u64 nonce;u32 operation,phase,attempts,completed,closed,unknown;
 i64 status,pid,euid;u64 inode[2],device[2],file_bytes[2];u8 reserved[32];
 i64 remount_status,readonly_status;u32 usr_initial_ro,restore_required,failed_file,reserved_ext;
#if PC_JOINT_LATCH_NEW_BOOT
 u8 actual_boot[40];
#endif
} report;
_Static_assert(sizeof(report)==(PC_JOINT_LATCH_NEW_BOOT?224:184),"joint program report ABI");
static u32 current_usr_ro;
static struct Stat original[2];static i64 files[2]={-1,-1};static u8 buffer[4096],mounts[16384];
static int equal(const void *a,const void *b,u32 n){const u8 *x=a,*y=b;for(u32 i=0;i<n;i++)if(x[i]!=y[i])return 0;return 1;}
static i64 closefd(i64 *fd){if(*fd<0)return 0;i64 v=sc(57,*fd,0,0,0,0,0);*fd=-1;return v;}
static i64 readat(i64 fd,void *p,u32 n,u64 at){u32 done=0;
 for(u32 i=0;done<n&&i<64;i++){i64 v=sc(67,fd,(i64)((u8*)p+done),n-done,at+done,0,0);
  if(v==-4)continue;if(v<=0||(u64)v>n-done)return v<0?v:-5;done+=(u32)v;}return done==n?0:-75;}
static i64 writeat(i64 fd,const void *p,u32 n,u64 at){u32 done=0;
 for(u32 i=0;done<n&&i<64;i++){report.attempts++;i64 v=sc(68,fd,(i64)((const u8*)p+done),n-done,at+done,0,0);
  if(v<=0||(u64)v>n-done)return v<0?v:-5;done+=(u32)v;}return done==n?0:-75;}
static i64 bootcheck(void){
 i64 fd=sc(56,-100,(i64)PC_JOINT_BOOT_PATH,AP_A64_OPEN_READ,0,0,0);if(fd<0)return fd;
 i64 r=readat(fd,buffer,37,0),c=closefd(&fd);if(r||c)return r?r:c;
#if PC_JOINT_LATCH_NEW_BOOT
 if(equal(buffer,pc_joint_boot_id,37))return -116;
 if(report.actual_boot[0])return equal(buffer,report.actual_boot,37)?0:-116;
 if(buffer[36]!='\n')return -116;
 for(u32 i=0;i<37;i++)report.actual_boot[i]=buffer[i];return 0;
#else
 return equal(buffer,pc_joint_boot_id,37)?0:-116;
#endif
}
static i64 mountcheck(void){
#ifdef PC_JOINT_FIXTURE
 current_usr_ro=0;if(report.usr_initial_ro==0xffffffffu)report.usr_initial_ro=0;
 i64 fd=sc(56,-100,(i64)"/simulation/pc-joint-fixture",AP_A64_OPEN_READ,0,0,0);if(fd<0)return fd;
 i64 r=readat(fd,buffer,21,0),c=closefd(&fd);return r?r:c?c:equal(buffer,"OFFLINE_JOINT_VM_ONLY",21)?0:-95;
#else
 i64 fd=sc(56,-100,(i64)"/proc/self/mounts",AP_A64_OPEN_READ,0,0,0);if(fd<0)return fd;
 u32 done=0;i64 result=-75;
 for(u32 i=0;i<256;i++){i64 n=sc(63,fd,(i64)(mounts+done),sizeof(mounts)-done,0,0,0);
  if(n==-4)continue;if(n<0){result=n;break;}if(!n){result=0;break;}if((u64)n>=sizeof(mounts)-done)break;done+=(u32)n;}
 i64 closed=closefd(&fd);if(result||closed)return result?result:closed;
 const char *prefix[2]={"/dev/nflasha8 /cp vfat ","/dev/nflasha15 /usr ext2 "};
 for(u32 file=0;file<2;file++){u32 n=0,count=0;while(prefix[file][n])n++;
  for(u32 i=0;i+n+3<=done;i++)if((!i||mounts[i-1]=='\n')&&equal(mounts+i,prefix[file],n)){
    const u8 *mode=mounts+i+n;
    int ro=equal(mode,"ro,",3),rw=equal(mode,"rw,",3);
    if(!ro&&!rw)return -30;
    if(!file&&ro&&PC_JOINT_OPERATION)return -30;
    if(file)current_usr_ro=(u32)ro;count++;
  }if(count!=1)return -30;
 }if(report.usr_initial_ro==0xffffffffu)report.usr_initial_ro=current_usr_ro;return 0;
#endif
}
static i64 usr_remount(u32 ro){
 /* Same fixed ext2 remount flags as src/fl23/native/installer.c. */
 i64 r=sc(40,0,(i64)"/usr",0,0xc30ul+ro,0,0);if(r)return r;
 r=mountcheck();return r?r:current_usr_ro==ro?0:-30;
}
static i64 inspect(u32 file,int writable){
 files[file]=sc(56,-100,(i64)pc_joint_paths[file],writable?AP_A64_OPEN_RDWR:AP_A64_OPEN_READ,0,0,0);if(files[file]<0){report.failed_file=file+1;return files[file];}
 struct Stat st;i64 r=sc(80,files[file],(i64)&st,0,0,0,0);if(r)return r;
 if((st.mode&0170000)!=0100000||st.size!=(i64)pc_joint_sizes[file]||st.nlink!=1)return -84;
 if(report.phase>=2)return st.ino==original[file].ino&&st.dev==original[file].dev?0:-116;
 for(u32 i=0;i<sizeof(st);i++)((volatile u8*)&original[file])[i]=((const volatile u8*)&st)[i];
 report.inode[file]=st.ino;report.device[file]=st.dev;report.file_bytes[file]=st.size;return 0;
}
static i64 check(int after){
 for(u32 i=0;i<sizeof(pc_joint_windows)/sizeof(pc_joint_windows[0]);i++){
  const struct Window *w=&pc_joint_windows[i];
  if(w->file>1||!w->length||w->length>sizeof(buffer)||w->offset>pc_joint_sizes[w->file]||w->length>pc_joint_sizes[w->file]-w->offset)return -22;
  i64 r=readat(files[w->file],buffer,w->length,w->offset);if(r)return r;
  if(!equal(buffer,after?w->after:w->before,w->length))return -84;
 }return 0;
}
static void work(void){
 if(report.euid){report.status=-13;return;}
 report.status=bootcheck();if(report.status)return;
 report.status=mountcheck();if(report.status)return;report.phase=1;
 for(u32 i=0;i<2;i++){report.status=inspect(i,0);if(report.status)return;}
 report.status=check(PC_JOINT_OPERATION==2);if(report.status)return;report.phase=2;
 if(!PC_JOINT_OPERATION)return;
 for(u32 i=0;i<2;i++){report.status=closefd(&files[i]);if(report.status)return;}
 if(report.usr_initial_ro&&(PC_JOINT_WRITE_MASK&2u)){
  report.restore_required=1;report.remount_status=usr_remount(0);
  if(report.remount_status){report.status=report.remount_status;return;}
 }
 for(u32 i=0;i<2;i++){report.status=inspect(i,(PC_JOINT_WRITE_MASK>>i)&1u);if(report.status)return;}
 report.status=bootcheck();if(report.status)return;
 report.status=check(PC_JOINT_OPERATION==2);if(report.status)return;report.phase=3;
 u32 n=sizeof(pc_joint_windows)/sizeof(pc_joint_windows[0]);
 for(u32 i=0;i<n;i++){
  const struct Window *w=&pc_joint_windows[PC_JOINT_OPERATION==2?n-1-i:i];
  report.status=writeat(files[w->file],PC_JOINT_OPERATION==2?w->before:w->after,w->length,w->offset);
  if(report.status)return;report.completed++;
#ifdef PC_JOINT_FIXTURE
  if(PC_JOINT_ABORT_AFTER&&report.completed==PC_JOINT_ABORT_AFTER){report.status=-5;return;}
#endif
 }
 for(u32 i=0;i<2;i++)if(PC_JOINT_WRITE_MASK&(1u<<i)){report.status=sc(82,files[i],0,0,0,0,0);if(report.status)return;}
 report.phase=4;report.status=check(PC_JOINT_OPERATION==1);if(report.status)return;
 for(u32 i=0;i<2;i++){
  struct Stat st;report.status=sc(80,files[i],(i64)&st,0,0,0,0);if(report.status)return;
  if(st.ino!=original[i].ino||st.dev!=original[i].dev||st.size!=(i64)pc_joint_sizes[i]){report.status=-116;return;}
 }
 report.status=mountcheck();if(!report.status)report.phase=5;
}
static int writeall(i64 fd,const void *p,u32 n){u32 done=0;
 for(u32 i=0;done<n&&i<64;i++){i64 r=sc(64,fd,(i64)((const u8*)p+done),n-done,0,0,0);if(r==-4)continue;if(r<=0||(u64)r>n-done)return -5;done+=(u32)r;}return done==n?0:-75;}
#ifdef PC_JOINT_JOB_API
__attribute__((visibility("default"))) int camera_job_run_v1(const struct camera_job_sink *sink,uint64_t nonce){
 if(nonce!=PC_JOINT_NONCE)return -116;
#elif PC_JOINT_LATCH_NEW_BOOT
__attribute__((constructor)) static void joint_program_constructor(void){
#else
__attribute__((visibility("default"))) void _init(void){
#endif
#ifndef PC_JOINT_JOB_API
 i64 output=sc(56,-100,(i64)PC_JOINT_REPORT,AP_A64_OPEN_EXCLUSIVE,0600,0,0);if(output<0)return;
#endif
#if PC_JOINT_LATCH_NEW_BOOT
 const u8 magic[]="PCPAIR03";
#else
 const u8 magic[]="PCPAIR02";
#endif
 for(u32 i=0;i<8;i++)report.magic[i]=magic[i];
 report.abi=PC_JOINT_LATCH_NEW_BOOT?3:2;report.bytes=sizeof(report);report.nonce=PC_JOINT_NONCE;report.operation=PC_JOINT_OPERATION;report.usr_initial_ro=0xffffffffu;
 report.pid=sc(172,0,0,0,0,0,0);report.euid=sc(175,0,0,0,0,0,0);
#ifdef PC_JOINT_JOB_API
 if(sink->publish(sink->context,&report,sizeof(report)))return -5;
 work();
#else
 report.status=sc(35,-100,(i64)PC_JOINT_SELF,0,0,0,0);if(!report.status)work();
#endif
 for(u32 i=0;i<2;i++){
  i64 c=closefd(&files[i]);if(c){if(!report.status)report.status=-117;}else report.closed|=1u<<i;
 }
 if(report.restore_required)report.readonly_status=usr_remount(1);
 else if(report.usr_initial_ro!=0xffffffffu){
  report.readonly_status=mountcheck();
  if(!report.readonly_status&&current_usr_ro!=report.usr_initial_ro)report.readonly_status=-30;
 }
 if(report.readonly_status&&!report.status)report.status=-117;
 report.unknown=report.attempts&&report.status!=0;
 if(!report.status&&report.closed==3)report.phase=6;
#ifdef PC_JOINT_JOB_API
 if(sink->publish(sink->context,&report,sizeof(report)))return -117;
 return (int)report.status;
#else
 int written=writeall(output,&report,sizeof(report));if(!written)sc(82,output,0,0,0,0,0);closefd(&output);
#endif
}
