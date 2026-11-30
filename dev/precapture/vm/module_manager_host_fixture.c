/* Run a real host loader against the explicit CP wire fixture. */
#define main old_client_fixture_main
#include "module_client_host_fixture.c"
#undef main
#include "native_module_job.h"
#include "module_manager_profile.h"

struct manager_request {
    char magic[8];uint32_t abi,bytes;uint64_t session,nonce;
    uint32_t role,job_bytes;char leaf[64];uint64_t commit;
};
_Static_assert(sizeof(struct manager_request)==112,"request ABI");
static void write_request(uint64_t session,uint64_t nonce,unsigned role,const char *leaf,unsigned bytes){
    struct manager_request r={0};memcpy(r.magic,"PCJOB001",8);r.abi=1;r.bytes=sizeof(r);
    r.session=session;r.nonce=nonce;r.role=role;r.job_bytes=bytes;
    check(strlen(leaf)<sizeof(r.leaf),"job leaf extent");strcpy(r.leaf,leaf);
    r.commit=r.nonce^r.session^UINT64_C(0x50434a4f42303031);
    unlink(MANAGER_REQUEST_PATH);
    int fd=open(MANAGER_REQUEST_PATH,O_WRONLY|O_CREAT|O_EXCL,0600);
    check(fd>=0&&write(fd,&r,sizeof(r))==sizeof(r)&&!fsync(fd),"write request");close(fd);
}
static uint32_t read_word(const unsigned char *p,unsigned offset){uint32_t value;memcpy(&value,p+offset,4);return value;}
static uint64_t read_qword(const unsigned char *p,unsigned offset){uint64_t value;memcpy(&value,p+offset,8);return value;}
static void wait_phase(unsigned phase,uint64_t nonce,unsigned char *buffer){
    for(unsigned i=0;i<2000;i++){
        int fd=open(MANAGER_RESULT_PATH,O_RDONLY);
        if(fd>=0){ssize_t count=pread(fd,buffer,112+CAMERA_JOB_RESULT_CAP,0);close(fd);
            if(count>=112&&read_word(buffer,80)==phase&&(!nonce||read_qword(buffer,24)==nonce))return;}
        usleep(10000);
    }
    check(0,"manager phase timeout");
}
int main(int argc,char **argv){
    check(argc==6,"arguments");
    scenario=!strcmp(argv[5],"unknown")?1:0;released=1;
    ap=mmap(0,0x4000000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    check(ap!=MAP_FAILED,"AP fixture");
    unsigned char buffer[112+CAMERA_JOB_RESULT_CAP];
    void *manager=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
    check(manager!=0,"manager load");wait_phase(1,0,buffer);
    uint64_t session=read_qword(buffer,16);
    struct stat st;check(!stat(argv[2],&st),"job present");
    const char *leaf=strrchr(argv[2],'/');check(leaf!=0,"job leaf");leaf++;
    write_request(session,MODULE_CLIENT_NONCE,1,leaf,(unsigned)st.st_size);
    if(scenario==1){
        wait_phase(4,MODULE_CLIENT_NONCE,buffer);
        check(calls==1&&read_word(buffer,100)==0&&read_word(buffer,96)==CLIENT_REPORT_BYTES,"unknown held");
        check(!access(argv[2],F_OK),"unknown job file retained");
        void *held=dlopen(argv[2],RTLD_NOW|RTLD_NOLOAD);
        check(held!=0,"unknown code remains mapped");dlclose(held);
        check(!stat(argv[3],&st),"second job present");
        write_request(session,MODULE_CLIENT_NONCE+1,1,strrchr(argv[3],'/')+1,(unsigned)st.st_size);
        usleep(300000);
        int fd=open(MANAGER_RESULT_PATH,O_RDONLY);
        check(fd>=0&&pread(fd,buffer,sizeof(buffer),0)>=112,"unknown report retained");close(fd);
        check(read_qword(buffer,24)==MODULE_CLIENT_NONCE&&calls==1,"unknown blocks next job");
        puts("MANAGER_HOST_PASS unknown=1 calls=1 retained=1 next_job_blocked=1");
        return 0;
    }
    wait_phase(3,MODULE_CLIENT_NONCE,buffer);
    check(read_qword(buffer,24)==MODULE_CLIENT_NONCE,"job nonce");
    check(read_word(buffer,88)==1&&read_word(buffer,100)==1,"pure child unloaded");
    check(!read_word(buffer,84)&&calls==WIRE_COUNT,"full CP batch");
    check(read_word(buffer,104)==0&&read_word(buffer,96)==CLIENT_REPORT_BYTES,"complete report");
    char snapshot[256];
    check(snprintf(snapshot,sizeof(snapshot),"%s.first",MANAGER_RESULT_PATH)<sizeof(snapshot),"snapshot path");
    int receipt=open(snapshot,O_WRONLY|O_CREAT|O_EXCL,0600);
    check(receipt>=0&&write(receipt,buffer+112,CLIENT_REPORT_BYTES)==CLIENT_REPORT_BYTES,"save first job payload");close(receipt);
    check(access(argv[2],F_OK)!=0,"owned job file removed after unload");
    check(!dlopen(argv[2],RTLD_NOW|RTLD_NOLOAD),"module absent after unload");
    check(!stat(argv[3],&st),"second job present");
    leaf=strrchr(argv[3],'/')+1;
    write_request(session,MODULE_CLIENT_NONCE+1,1,leaf,(unsigned)st.st_size);
    wait_phase(3,MODULE_CLIENT_NONCE+1,buffer);
    check(read_qword(buffer,24)==MODULE_CLIENT_NONCE+1&&read_word(buffer,100)==1,"second job unloaded");
    check(read_word(buffer+112,72)==4,"known AP phase4 payload preserved without CP unknown state");
    check(read_word(buffer,92)==0,"no retained AP callback module");
    check(!stat(argv[4],&st),"retained module present");
    write_request(session,MODULE_CLIENT_NONCE+2,2,strrchr(argv[4],'/')+1,(unsigned)st.st_size);
    wait_phase(3,MODULE_CLIENT_NONCE+2,buffer);
    check(read_word(buffer,88)==2&&read_word(buffer,92)==1&&read_word(buffer,100)==0,"callback module retained");
    check(!access(argv[4],F_OK),"retained module file kept");
    void *held=dlopen(argv[4],RTLD_NOW|RTLD_NOLOAD);
    check(held!=0,"retained module mapped");dlclose(held);
    printf("MANAGER_HOST_PASS calls=%u session=%llu pure_unloaded=2 callback_retained=1\n",calls,(unsigned long long)session);
    return 0;
}
