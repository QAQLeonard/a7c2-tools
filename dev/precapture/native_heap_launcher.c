/* Unloadable fixed SDK entry. Only the separate auxiliary DSO owns a thread.
 * Retain its validated file descriptor and module even on load uncertainty. */
#define _GNU_SOURCE
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdio.h>
#include <string.h>
#include <dlfcn.h>
#include "heap_launcher_profile.h"
static struct {char magic[8];uint32_t abi,bytes;uint64_t nonce;int64_t status,pid;
    uint32_t attempted,returned;int64_t retained_fd;uint64_t reserved;} report;
_Static_assert(sizeof(report)==64,"heap launcher ABI");
static int persist(int fd){
    size_t at=0;
    while(at<sizeof(report)){
        ssize_t n=pwrite(fd,(char*)&report+at,sizeof(report)-at,at);
        if(n<=0)return -5;at+=(size_t)n;
    }
    return fsync(fd)?-5:0;
}
static int verified(void){
    int fd=open(HEAP_AUX_PATH,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)return -1;
    struct stat st;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=1||st.st_size!=HEAP_AUX_BYTES){close(fd);return -1;}
    return fd;
}
__attribute__((constructor))static void start(void){
    int output=open(HEAP_LOAD_REPORT,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);if(output<0)return;
    memcpy(report.magic,"HPLOAD01",8);report.abi=1;report.bytes=sizeof(report);
    report.nonce=HEAP_LAUNCH_NONCE;report.pid=getpid();report.retained_fd=-1;report.status=-115;
    if(persist(output)){close(output);return;}
    int fd=verified();
    if(fd<0){report.status=-3001;persist(output);close(output);return;}
    report.retained_fd=fd;
    if(unlink("/tmp/jiritsu/libJit.so")){report.status=-3007;persist(output);close(output);return;}
    char path[64];snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
    report.attempted=1;
    if(persist(output)){close(output);return;}
    void *module=dlopen(path,RTLD_NOW|RTLD_LOCAL);
    report.returned=1;report.status=module?0:-3002;
#ifdef HEAP_AUX_READY_SYMBOL
    if(module){
        int(*ready)(void)=(void*)dlsym(module,HEAP_AUX_READY_SYMBOL);
        report.status=ready?ready():-3008;
    }
#endif
    /* No callbacks or worker refer back to this launcher. Do not close fd or
     * dlclose module; the unique NODELETE auxiliary owns their lifetime. */
    persist(output);close(output);
}
