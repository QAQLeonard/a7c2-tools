/* SDK-process metadata only: no CP request,program or setting write. */
#define _GNU_SOURCE
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <link.h>
#include <string.h>
#include "pc_snapshot_profile.private.h"
static struct {char magic[8];uint32_t abi,bytes;uint64_t nonce;
    int64_t status,pid,euid;char boot[40];uint32_t read_bytes,binding_loaded;} report;
_Static_assert(sizeof(report)==96,"snapshot ABI");
static int module(struct dl_phdr_info *p,size_t n,void *unused){
    (void)n;(void)unused;
    if(p->dlpi_name&&strstr(p->dlpi_name,"/a7c2-dex-")&&strstr(p->dlpi_name,"/core.so"))report.binding_loaded|=2;
    return 0;
}
__attribute__((constructor)) static void snapshot(void){
    int out=open(PC_SNAPSHOT_REPORT,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(out<0)return;
    memcpy(report.magic,"PCSNAP01",8);report.abi=1;report.bytes=sizeof(report);report.nonce=PC_SNAPSHOT_NONCE;
    report.pid=getpid();report.euid=geteuid();report.status=-1;
    if(!unlink(PC_SNAPSHOT_SELF)){
        int fd=open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        if(fd>=0){ssize_t n=read(fd,report.boot,39);int closed=close(fd);
            if(n==37&&report.boot[36]=='\n'&&!closed){report.read_bytes=37;report.status=0;}}
        void *h=dlopen("a7c2-precapture-binding.so",RTLD_NOW|RTLD_NOLOAD|RTLD_LOCAL);
        if(h){report.binding_loaded|=1;if(dlclose(h))report.status=-2;}
        dl_iterate_phdr(module,0);
    }
    size_t done=0;while(done<sizeof(report)){
        ssize_t n=write(out,(const char *)&report+done,sizeof(report)-done);if(n<=0)break;done+=(size_t)n;
    }fsync(out);close(out);
}
