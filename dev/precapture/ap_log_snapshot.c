/* Fixed AP-only RAM log snapshot initializer. No Sony API,message,CP,DMA,
 * ioctl,thread,signal,filter change or freeze/resume. mmap is READ ONLY and
 * admits ONLY the original AP binary-log span after fresh proc geometry and
 * System RAM checks. Two byte samples are observations,not a terminal fence.
 * Compiled only by a private one-use operator;this is not an installer.
 */
#include "ap_linux_aarch64.h"
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;
#define LOG_BASE 0x405000000UL
#ifndef PC_LOG_BYTES
#define PC_LOG_BYTES 0x778000u
#endif
#define NONCE 0x255ca751u
#define OUT "/tmp/jiritsu/a7c2.log255.result"
#define DONE "/tmp/jiritsu/a7c2.log255.closed"
static i64 sc(i64 n,i64 a,i64 b,i64 c,i64 d,i64 e,i64 f) {
    register i64 x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c;
    register i64 x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x8 __asm__("x8")=n;
    __asm__ volatile("svc 0":"+r"(x0):"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x8):"memory","cc");
    return x0;
}
struct Head {
    u8 magic[8];u32 version,bytes,nonce,phase;
    i64 status,unmap,memclose,self_unlink;
    u64 address;u32 span,pid,model,before_n,after_n,iomem_n,same,maps_n;
    u8 boot[40];
};
static struct {
    struct Head head;
    u8 before[8192],after[8192],iomem[16384],maps[524288];
    u64 first[PC_LOG_BYTES/8],second[PC_LOG_BYTES/8];
} result;
#define maps result.maps
static i64 open_read(const char *p){return sc(56,-100,(i64)p,AP_A64_OPEN_READ,0,0,0);}
static i64 close_fd(i64 fd){return sc(57,fd,0,0,0,0,0);}
static int same(const u8 *a,const u8 *b,u32 n){for(u32 i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
static i64 read_text(const char *path,u8 *b,u32 cap) {
    i64 fd=open_read(path);if(fd<0)return fd;
    u32 done=0; i64 status=-75;
    for(u32 i=0;i<256;i++) {
        i64 n=sc(63,fd,(i64)(b+done),cap-done,0,0,0);
        if(n==-4)continue;
        if(n<0){status=n;break;}
        if(!n){status=done;break;}
        if((u64)n>=cap-done){status=-75;break;}
        done+=(u32)n;
    }
    if(close_fd(fd))return -117;
    return status;
}
static int hex(const u8 *p,u32 end,u32 *at,u64 *v) {
    u32 start=*at;*v=0;
    while(*at<end) {
        u8 c=p[*at];u32 digit;
        if(c>='0'&&c<='9')digit=c-'0';
        else if(c>='a'&&c<='f')digit=c-'a'+10;
        else if(c>='A'&&c<='F')digit=c-'A'+10;
        else break;
        if(*at-start>=16)return 0;
        *v=(*v<<4)|digit;(*at)++;
    }
    return *at>start;
}
static int match(const u8 *p,u32 at,u32 end,const char *s) {
    for(u32 i=0;s[i];i++)if(at+i>=end||p[at+i]!=(u8)s[i])return 0;
    return 1;
}
static int scalar(const u8 *p,u32 n,const char *key,u64 wanted) {
    u32 count=0;
    for(u32 start=0;start<n;) {
        u32 end=start;while(end<n&&p[end]!='\n')end++;
        if(match(p,start,end,key)) {
            u32 at=start;while(at<end&&p[at]!=':')at++;
            if(at==end)return 0;
            at++;while(at<end&&p[at]==' ')at++;
            if(at+2<end&&p[at]=='0'&&p[at+1]=='x')at+=2;
            u64 v;if(!hex(p,end,&at,&v)||v!=wanted)return 0;
            count++;
        }
        start=end+1;
    }
    return count==1;
}
static int geometry(const u8 *p,u32 n) {
    return scalar(p,n,"Log Buffer Address",LOG_BASE)&&
           scalar(p,n,"Log Buffer Size",PC_LOG_BYTES);
}
static int ram(const u8 *p,u32 n) {
    u32 count=0;
    for(u32 start=0;start<n;) {
        u32 end=start;while(end<n&&p[end]!='\n')end++;
        u32 at=start;while(at<end&&p[at]==' ')at++;
        u64 lo,hi;
        if(!hex(p,end,&at,&lo)||at>=end||p[at++]!='-'||!hex(p,end,&at,&hi))return 0;
        if(match(p,at,end," : System RAM")&&lo<=LOG_BASE&&
           hi>=LOG_BASE+PC_LOG_BYTES-1)count++;
        start=end+1;
    }
    return count==1;
}
static int model(void) {
    i64 n=read_text("/proc/self/maps",maps,sizeof(maps));if(n<0)return (int)n;
    result.head.maps_n=(u32)n;
    u64 base=0;u32 count=0;
    for(u32 start=0;start<(u32)n;) {
        u32 end=start;while(end<(u32)n&&maps[end]!='\n')end++;
        const char tail[]="/appFw.so";u32 len=sizeof(tail)-1;
        if(end-start>len&&same(maps+end-len,(const u8*)tail,len)) {
            u32 at=start;u64 lo,hi,off;
            if(!hex(maps,end,&at,&lo)||at>=end||maps[at++]!='-'||!hex(maps,end,&at,&hi))return -84;
            if(end-at<7||maps[at++]!=' ')return -84;
            if(maps[at]!='r'){start=end+1;continue;} /* Original ELF guard gap. */
            at+=4;if(at>=end||maps[at++]!=' '||!hex(maps,end,&at,&off))return -84;
            if(!off){base=lo;count++;}
        }
        start=end+1;
    }
    if(count!=1||base+0x5bc35b4<base)return -84;
    /* The exact target model cell must be covered by an existing AP mapping.
     * No direct native function or guessed physical AP read is performed.
     */
    count=0;
    for(u32 start=0;start<(u32)n;) {
        u32 end=start;while(end<(u32)n&&maps[end]!='\n')end++;
        const char tail[]="/appFw.so";u32 len=sizeof(tail)-1;
        if(end-start>len&&same(maps+end-len,(const u8*)tail,len)) {
            u32 at=start;u64 lo,hi;
            if(!hex(maps,end,&at,&lo)||maps[at++]!='-'||!hex(maps,end,&at,&hi))return -84;
            if(end-at<5||maps[at]!=' '||maps[at+1]!='r'){start=end+1;continue;}
            if(lo<=base+0x5bc35b0&&base+0x5bc35b4<=hi)count++;
        }
        start=end+1;
    }
    if(count!=1)return -14;
    i64 fd=open_read("/proc/self/mem");if(fd<0)return (int)fd;
    i64 got=sc(67,fd,(i64)&result.head.model,4,base+0x5bc35b0,0,0);
    i64 closed=close_fd(fd);
    return got==4&&!closed&&result.head.model==16?0:-84;
}
static int write_all(i64 fd,const void *data,u32 size) {
    u32 at=0;
    for(u32 calls=0;at<size&&calls<1024;calls++) {
        i64 n=sc(64,fd,(i64)((const u8*)data+at),size-at,0,0,0);
        if(n==-4)continue;
        if(n<=0||(u64)n>size-at)return -5;
        at+=(u32)n;
    }
    return at==size?0:-75;
}
static void collect(void) {
    struct Head *h=&result.head;
    if(sc(175,0,0,0,0,0,0)) {h->status=-1;return;}
    h->status=model();if(h->status)return;
    i64 n=read_text("/proc/sys/kernel/random/boot_id",h->boot,sizeof(h->boot));
    if(n!=37){h->status=n<0?n:-84;return;}
    n=read_text("/proc/osal/ulogio",result.before,sizeof(result.before));
    if(n<=0){h->status=n<0?n:-84;return;}h->before_n=(u32)n;
    if(!geometry(result.before,h->before_n)){h->status=-84;return;}
    n=read_text("/proc/iomem",result.iomem,sizeof(result.iomem));
    if(n<=0){h->status=n<0?n:-84;return;}h->iomem_n=(u32)n;
    if(!ram(result.iomem,h->iomem_n)){h->status=-84;return;}
    h->phase=2;
    i64 fd=open_read("/dev/mem");if(fd<0){h->status=fd;return;}
    u64 stat[16];
    n=sc(80,fd,(i64)stat,0,0,0,0);
    if(n||((stat[2]&0xf000)!=0x2000)||stat[4]!=0x101)h->status=-84;
    i64 mapping=-1;
    if(!h->status) {
        mapping=sc(222,0,PC_LOG_BYTES,AP_A64_PROT_READ,AP_A64_MAP_SHARED,fd,LOG_BASE);
        if(mapping<0)h->status=mapping;
    }
    if(!h->status) {
        h->phase=3;
        const volatile u64 *p=(const volatile u64*)mapping;
        for(u32 i=0;i<PC_LOG_BYTES/8;i++)result.first[i]=p[i];
        h->same=1;
        for(u32 i=0;i<PC_LOG_BYTES/8;i++) {
            result.second[i]=p[i];if(result.first[i]!=result.second[i])h->same=0;
        }
    }
    if(mapping>=0){h->unmap=sc(215,mapping,PC_LOG_BYTES,0,0,0,0);if(h->unmap)h->status=-117;}
    h->memclose=close_fd(fd);if(h->memclose)h->status=-117;
    if(h->status)return;
    n=read_text("/proc/osal/ulogio",result.after,sizeof(result.after));
    if(n<=0){h->status=n<0?n:-84;return;}h->after_n=(u32)n;
    if(!geometry(result.after,h->after_n))h->status=-116;
    u8 boot[40];n=read_text("/proc/sys/kernel/random/boot_id",boot,sizeof(boot));
    if(n!=37||!same(boot,h->boot,37))h->status=-116;
    h->phase=4;
}
__attribute__((visibility("default")))void _init(void) {
    struct Head *h=&result.head;const u8 magic[]="APLOG255";
    for(u32 i=0;i<8;i++)h->magic[i]=magic[i];
    h->version=1;h->bytes=sizeof(result);h->nonce=NONCE;h->phase=1;
    h->address=LOG_BASE;h->span=PC_LOG_BYTES;h->pid=(u32)sc(172,0,0,0,0,0,0);
    h->self_unlink=sc(35,-100,(i64)"/tmp/jiritsu/libJit.so",0,0,0,0);
    if(h->self_unlink)h->status=-117;else collect();
    i64 fd=sc(56,-100,(i64)OUT,AP_A64_OPEN_EXCLUSIVE,0600,0,0);
    if(fd<0)return;
    int status=write_all(fd,&result,sizeof(result));
    i64 sync=status?status:sc(82,fd,0,0,0,0,0),closed=close_fd(fd);
    if(status||sync||closed)return;
    struct {u8 tag[8];u32 nonce,bytes,pid,reserved;i64 wrote,synced,closed;} receipt;
    const u8 tag[]="LOGC255R";for(u32 i=0;i<8;i++)receipt.tag[i]=tag[i];
    receipt.nonce=NONCE;receipt.bytes=sizeof(result);receipt.pid=h->pid;receipt.reserved=0;
    receipt.wrote=sizeof(result);receipt.synced=sync;receipt.closed=closed;
    fd=sc(56,-100,(i64)DONE,AP_A64_OPEN_EXCLUSIVE,0600,0,0);
    if(fd>=0){if(!write_all(fd,&receipt,sizeof(receipt)))sc(82,fd,0,0,0,0,0);close_fd(fd);}
}
