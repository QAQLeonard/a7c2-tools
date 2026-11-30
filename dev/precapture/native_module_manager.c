/* One resident AP worker owns sequential, synchronous module jobs. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <dlfcn.h>
#include <sys/stat.h>
#include <stdio.h>
#include <errno.h>
#include "native_module_job.h"
#include "module_manager_profile.h"

struct request {
    char magic[8];
    uint32_t abi,bytes;
    uint64_t session,nonce;
    uint32_t role,job_bytes;
    char leaf[64];
    uint64_t commit;
};
_Static_assert(sizeof(struct request)==112,"manager request ABI");
struct result {
    char magic[8];
    uint32_t abi,bytes;
    uint64_t session,nonce;
    int64_t pid;
    char boot[40];
    uint32_t phase;
    int32_t error;
    uint32_t role,retained,payload_bytes,child_unloaded,io_flags,reserved;
    unsigned char payload[CAMERA_JOB_RESULT_CAP];
};
_Static_assert(offsetof(struct result,payload)==112,"manager result ABI");

static struct result result;
static int result_fd=-1;
static uint64_t last_nonce;
static void *retained[8];
static int start_status=-115;
__attribute__((visibility("default"))) int camera_manager_start_status_v1(void){
    return __atomic_load_n(&start_status,__ATOMIC_ACQUIRE);
}

static int publish(void){
    size_t bytes=offsetof(struct result,payload)+result.payload_bytes;
    size_t at=0;
    while(at<bytes){
        ssize_t n=pwrite(result_fd,(char*)&result+at,bytes-at,(off_t)at);
        if(n<=0)return -5;
        at+=(size_t)n;
    }
    if(ftruncate(result_fd,(off_t)bytes)||fsync(result_fd))return -5;
    return 0;
}
static int publish_job(void *context,const void *payload,size_t bytes){
    (void)context;
    if(bytes>sizeof(result.payload))return -116;
    memcpy(result.payload,payload,bytes);
    result.payload_bytes=(uint32_t)bytes;
    if(bytes>=76&&!memcmp(payload,"CP",2)&&((const uint32_t*)payload)[18]==4u)result.phase=4;
    if(publish()){result.io_flags|=1u;return -5;}
    return 0;
}
static int valid_leaf(const char *leaf){
    if(memcmp(leaf,"pc-",3))return 0;
    for(unsigned i=3;i<19;i++)if(!((leaf[i]>='0'&&leaf[i]<='9')||(leaf[i]>='a'&&leaf[i]<='f')))return 0;
    return !strcmp(leaf+19,"-a.so");
}
static int read_request(struct request *r){
    int fd=open(MANAGER_REQUEST_PATH,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return 0;
    struct stat st;
    int ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_size==(off_t)sizeof(*r)&&
        pread(fd,r,sizeof(*r),0)==(ssize_t)sizeof(*r);
    close(fd);
    if(!ok||memcmp(r->magic,"PCJOB001",8)||r->abi!=1||r->bytes!=sizeof(*r)||
       r->session!=result.session||!r->nonce||r->commit!=(r->nonce^r->session^UINT64_C(0x50434a4f42303031))||
       (r->role!=1&&r->role!=2)||!r->job_bytes||!memchr(r->leaf,0,sizeof(r->leaf))||!valid_leaf(r->leaf))return 0;
    return 1;
}
static void run_job(const struct request *r){
    char path[256];
    int count=snprintf(path,sizeof(path),"%s/%s",MANAGER_JOB_DIRECTORY,r->leaf);
    result.nonce=r->nonce;result.role=r->role;result.error=-115;result.phase=2;
    result.payload_bytes=0;result.child_unloaded=0;result.io_flags=0;
    if(count<0||(size_t)count>=sizeof(path)){result.error=-116;result.phase=5;publish();return;}
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    struct stat st;
    if(fd<0||fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=1||st.st_size!=r->job_bytes){
        if(fd>=0)close(fd);
        result.error=-3001;result.phase=5;publish();return;
    }
    if(publish()){close(fd);return;}
    void *module=dlopen(path,RTLD_NOW|RTLD_LOCAL);
    if(!module){close(fd);result.error=-3002;result.phase=5;publish();return;}
    if(r->role==2){
        if(result.retained>=8){result.error=-28;result.phase=4;publish();for(;;)pause();}
        retained[result.retained++]=module;
        close(fd);result.error=0;result.phase=3;publish();return;
    }
    camera_job_run_v1_fn run=(camera_job_run_v1_fn)dlsym(module,"camera_job_run_v1");
    if(!run){result.error=-3003;result.phase=4;publish();for(;;)pause();}
    const struct camera_job_sink sink={CAMERA_JOB_ABI,sizeof(sink),0,publish_job};
    int status=run(&sink,r->nonce);
    if(result.phase==4){result.error=-117;publish();for(;;)pause();}
    if(dlclose(module)){result.error=-3004;result.phase=4;publish();for(;;)pause();}
    close(fd);
    result.child_unloaded=1;result.error=status;result.phase=3;
    /* Only the exact owned job inode is removed after its code has unloaded. */
    struct stat current;
    if(lstat(path,&current)||current.st_dev!=st.st_dev||current.st_ino!=st.st_ino||unlink(path)){
        result.phase=5;result.error=-3005;result.io_flags|=2u;
    }
    publish();
}
static void *worker(void *unused){
    (void)unused;
    for(;;){
        struct request r;
        if(read_request(&r)&&r.nonce!=last_nonce){
            last_nonce=r.nonce;
            run_job(&r);
        }
        usleep(100000);
    }
}
__attribute__((constructor))static void start(void){
    result_fd=open(MANAGER_RESULT_PATH,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(result_fd<0){start_status=-errno;return;}
    int fd=open("/dev/urandom",O_RDONLY|O_CLOEXEC);
    if(fd<0||read(fd,&result.session,8)!=8){start_status=fd<0?-errno:-5;if(fd>=0)close(fd);return;}
    close(fd);
    fd=open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC);
    if(fd<0){start_status=-errno;return;}
    ssize_t n=read(fd,result.boot,39);close(fd);
    if(n!=37||result.boot[36]!='\n'){start_status=-5;return;}
    memcpy(result.magic,"PCMGR001",8);result.abi=1;result.bytes=sizeof(result);
    result.pid=getpid();result.phase=1;
    if(publish()){start_status=-5;return;}
    pthread_t thread;
    int created=pthread_create(&thread,0,worker,0);
    if(created){start_status=-created;result.phase=5;result.error=-created;publish();return;}
    pthread_detach(thread);
    __atomic_store_n(&start_status,0,__ATOMIC_RELEASE);
}
