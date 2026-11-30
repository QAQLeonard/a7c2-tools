/* Fixed CP/Liro identity diagnostic transaction. No shell,raw flash,remount,
 * settings,capture,CP request,existing RAM patch or arbitrary path/offset input.
 * Private compile-time manifest fixes all windows. Mode0 checks only;mode1
 * applies;mode2 inverses. Host must retain exact backups/full file readback.
 */
#include "ap_linux_aarch64.h"
typedef unsigned char u8;typedef unsigned int u32;typedef unsigned long u64;typedef long i64;
static i64 sc(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e,i64 f){
 register i64 x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x8 __asm__("x8")=n;
 __asm__ volatile("svc 0":"+r"(x0):"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x8):"memory","cc");return x0;}
struct Window {u32 file,length;u64 offset;const u8 *before,*after;};
#include "identity_manifest.private.h"
#define PROGRAM_COUNT (sizeof(paths)/sizeof(paths[0]))
_Static_assert(PROGRAM_COUNT>=1&&PROGRAM_COUNT<=2,"Fixed one/two-program manifest only");
struct Stat {u64 dev,ino;u32 mode,nlink,uid,gid;u64 rdev,pad1;i64 size;u32 blksize,pad2;u64 blocks,rest[7];};
struct Report {u8 magic[8];u32 version,mode,phase,writes;i64 status,rollback,cleanup,euid,pid;u64 ino[2],size[2];u8 reserved[32];};
static struct Report r;
static struct Stat original[2];static i64 files[2]={-1,-1};static u8 buffer[4096],mounts[16384];
static int same(const u8*a,const u8*b,u32 n){for(u32 i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
static i64 closefd(i64 *fd){if(*fd<0)return 0;i64 v=sc(57,*fd,0,0,0,0,0);*fd=-1;return v;}
static i64 readat(i64 fd,void *b,u32 n,u64 at){u32 done=0;
 for(u32 i=0;done<n&&i<32;i++){i64 v=sc(67,fd,(i64)((u8*)b+done),n-done,at+done,0,0);if(v==-4)continue;if(v<=0||(u64)v>n-done)return v<0?v:-5;done+=(u32)v;}return done==n?0:-75;}
static i64 writeat(i64 fd,const u8*b,u32 n,u64 at){u32 done=0;
 for(u32 i=0;done<n&&i<32;i++){i64 v=sc(68,fd,(i64)(b+done),n-done,at+done,0,0);if(v==-4)continue;if(v<=0||(u64)v>n-done)return v<0?v:-5;done+=(u32)v;}return done==n?0:-75;}
static i64 mountcheck(void){
 i64 fd=sc(56,-100,(i64)"/proc/self/mounts",AP_A64_OPEN_READ,0,0,0);if(fd<0)return fd;
 u32 done=0;i64 status=-75;
 for(u32 i=0;i<256;i++){i64 n=sc(63,fd,(i64)(mounts+done),sizeof(mounts)-done,0,0,0);
  if(n==-4)continue;if(n<0){status=n;break;}if(!n){status=0;break;}if((u64)n>=sizeof(mounts)-done)break;done+=(u32)n;}
 i64 c=closefd(&fd);if(status||c)return status?status:c;
 const char *prefix[2]={"/dev/nflasha8 /cp vfat rw,","/dev/nflasha3 /system vfat rw,"};
 for(u32 file=0;file<PROGRAM_COUNT;file++){u32 n=0,count=0;while(prefix[file][n])n++;
  for(u32 i=0;i+n<=done;i++)if((!i||mounts[i-1]=='\n')&&same(mounts+i,(const u8*)prefix[file],n))count++;
  if(count!=1)return -30;
 }return 0;
}
static i64 inspect(u32 i,int writable){
 files[i]=sc(56,-100,(i64)paths[i],writable?AP_A64_OPEN_RDWR:AP_A64_OPEN_READ,0,0,0);if(files[i]<0)return files[i];
 struct Stat st;i64 v=sc(80,files[i],(i64)&st,0,0,0,0);if(v)return v;
 if((st.mode&0170000)!=0100000||st.size!=(i64)sizes[i])return -84;
 if(writable){if(st.ino!=original[i].ino||st.dev!=original[i].dev)return -116;}
 else {
  /* Keep this small freestanding worker independent of compiler memcpy/RT
   * helpers. Those helpers otherwise import an oversized shared runtime.
   */
  for(u32 j=0;j<sizeof(st);j++)((volatile u8*)&original[i])[j]=((const volatile u8*)&st)[j];
  r.ino[i]=st.ino;r.size[i]=st.size;
 }return 0;
}
static i64 check(int after){
 for(u32 i=0;i<sizeof(windows)/sizeof(windows[0]);i++){
  const struct Window*w=&windows[i];
  if(w->file>=PROGRAM_COUNT||!w->length||w->length>sizeof(buffer)||w->offset>sizes[w->file]||w->length>sizes[w->file]-w->offset)return -22;
  i64 v=readat(files[w->file],buffer,w->length,w->offset);if(v)return v;
  if(!same(buffer,after?w->after:w->before,w->length))return -84;
 }return 0;
}
static i64 patch(int after,int reverse){
 u32 n=sizeof(windows)/sizeof(windows[0]);
 for(u32 j=0;j<n;j++){
  const struct Window*w=&windows[reverse?n-1-j:j];r.writes++;
  i64 v=writeat(files[w->file],after?w->after:w->before,w->length,w->offset);if(v)return v;
 }
 for(u32 i=0;i<PROGRAM_COUNT;i++){i64 v=sc(82,files[i],0,0,0,0,0);if(v)return v;}
 return check(after);
}
static void work(void){
 struct {u8 magic[8];u32 mode,reserved;} req;
 i64 fd=sc(56,-100,(i64)REQUEST_PATH,AP_A64_OPEN_READ,0,0,0);if(fd<0){r.status=fd;return;}
 r.status=readat(fd,&req,sizeof(req),0);i64 c=closefd(&fd);if(r.status||c){if(!r.status)r.status=c;return;}
 const u8 magic[]="ID259RQ1";
 if(!same(req.magic,magic,8)||req.mode>2||req.reserved){r.status=-22;return;}
 r.mode=req.mode;if(r.euid){r.status=-13;return;}
 r.status=mountcheck();if(r.status)return;r.phase=1;
 for(u32 i=0;i<PROGRAM_COUNT;i++){r.status=inspect(i,0);if(r.status)return;}
 r.status=check(req.mode==2);if(r.status)return;r.phase=2;
 if(!req.mode){r.phase=9;return;}
 for(u32 i=0;i<PROGRAM_COUNT;i++){r.status=closefd(&files[i]);if(r.status)return;}
 for(u32 i=0;i<PROGRAM_COUNT;i++){r.status=inspect(i,1);if(r.status)return;}
 r.status=check(req.mode==2);if(r.status)return;r.phase=3;
 r.status=patch(req.mode==1,0);
 if(r.status){r.rollback=patch(req.mode==2,1);return;}
 for(u32 i=0;i<PROGRAM_COUNT;i++){struct Stat st;r.status=sc(80,files[i],(i64)&st,0,0,0,0);if(r.status)return;
  if(st.ino!=original[i].ino||st.dev!=original[i].dev||st.size!=(i64)sizes[i]){r.status=-116;return;}}
 r.status=mountcheck();if(!r.status)r.phase=9;
}
static int writeall(i64 fd,const void*p,u32 n){u32 done=0;for(u32 i=0;done<n&&i<256;i++){
 i64 v=sc(64,fd,(i64)((const u8*)p+done),n-done,0,0,0);if(v==-4)continue;if(v<=0||(u64)v>n-done)return -5;done+=(u32)v;}return done==n?0:-75;}
__attribute__((visibility("default")))void _init(void){
 const u8 magic[]="ID259RS1";for(u32 i=0;i<8;i++)r.magic[i]=magic[i];r.version=1;
 r.cleanup=sc(35,-100,(i64)"/tmp/jiritsu/libJit.so",0,0,0,0);r.euid=sc(175,0,0,0,0,0,0);r.pid=sc(172,0,0,0,0,0,0);
 if(r.cleanup)r.status=-117;else work();
 for(u32 i=0;i<PROGRAM_COUNT;i++){i64 v=closefd(&files[i]);if(v&&!r.status)r.status=-117;}
 i64 fd=sc(56,-100,(i64)RESULT_PATH,AP_A64_OPEN_EXCLUSIVE,0600,0,0);if(fd<0)return;
 int v=writeall(fd,&r,sizeof(r));i64 sync=v?v:sc(82,fd,0,0,0,0,0),closed=closefd(&fd);if(v||sync||closed)return;
 struct {u8 magic[8];u32 mode,bytes;i64 wrote,sync,closed;} receipt;
 const u8 tag[]="IDC259R1";for(u32 i=0;i<8;i++)receipt.magic[i]=tag[i];receipt.mode=r.mode;receipt.bytes=sizeof(r);
 receipt.wrote=sizeof(r);receipt.sync=sync;receipt.closed=closed;
 fd=sc(56,-100,(i64)CLOSE_PATH,AP_A64_OPEN_EXCLUSIVE,0600,0,0);
 if(fd>=0){if(!writeall(fd,&receipt,sizeof(receipt)))sc(82,fd,0,0,0,0,0);closefd(&fd);}
}
