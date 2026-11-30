/* One retained AP batch. No firmware/settings writes or shutter requests. */
#define _GNU_SOURCE
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <link.h>
#include "pc_binding_profile.private.h"
#include "module_client_profile.h"
#ifdef MODULE_JOB_API
#include "native_module_job.h"
#endif
#ifndef MODULE_FEATURE_ACTIVE_MASK
#define MODULE_FEATURE_ACTIVE_MASK 3u
#endif
struct step {uint32_t request[8],reply[16],operation,attempted,returned,valid;};
#ifdef MODULE_CONTROL_PUBLISH
#define MODULE_STAGES 32
#elif defined(MODULE_CONTROL_FEATURE)
#define MODULE_STAGES 28
#elif defined(MODULE_FRAME_DIAGNOSTICS)
#define MODULE_STAGES 72
#elif defined(MODULE_READ_FEATURE)
#define MODULE_STAGES 67
#elif defined(MODULE_FEATURE_BYTES)
#define MODULE_STAGES 25
#else
#define MODULE_STAGES 18
#endif
static struct {char magic[8];uint32_t abi,bytes;uint64_t nonce;int64_t pid;char boot[40];
    uint32_t phase,step;int32_t error;uint32_t finished,calls,upload_bytes,chunks,readback_bytes;
    struct step stages[MODULE_STAGES];} report;
_Static_assert(sizeof(report)==104+112*MODULE_STAGES,"Module batch report extent");
static int output=-1;static uintptr_t base;static unsigned matches;
#ifdef MODULE_JOB_API
static const struct camera_job_sink *job_sink;
#endif
static void(*sender)(uint32_t,const void*,uint64_t,unsigned short,void*,uint64_t);
static int persist(void){
#ifdef MODULE_JOB_API
    return job_sink->publish(job_sink->context,&report,sizeof(report));
#else
    size_t at=0;while(at<sizeof(report)){
        ssize_t n=pwrite(output,(char*)&report+at,sizeof(report)-at,at);
        if(n<=0)return -5;at+=(size_t)n;
    }return fsync(output)?-5:0;
#endif
}
static int find(struct dl_phdr_info*p,size_t n,void*unused){
    (void)n;(void)unused;unsigned a=0,b=0;
    for(unsigned i=0;i<p->dlpi_phnum;i++){
        const ElfW(Phdr)*s=p->dlpi_phdr+i;
        if(s->p_type!=PT_LOAD||(s->p_flags&5)!=5||s->p_memsz<64)continue;
        if(PC_AP_SENDER_RVA>=s->p_vaddr&&PC_AP_SENDER_RVA-s->p_vaddr<=s->p_memsz-64)a=1;
        if(PC_AP_GET_SWITCH_RVA>=s->p_vaddr&&PC_AP_GET_SWITCH_RVA-s->p_vaddr<=s->p_memsz-64)b=1;
    }
    if(a&&b&&!memcmp((void*)(p->dlpi_addr+PC_AP_SENDER_RVA),pc_ap_sender_words,64)&&
       !memcmp((void*)(p->dlpi_addr+PC_AP_GET_SWITCH_RVA),pc_ap_get_switch_words,64)){base=p->dlpi_addr;matches++;}
    return 0;
}
static void finish(int error){
    report.error=error;report.phase=3;report.finished=1;
#ifdef MODULE_JOB_API
    persist();
#else
    int written=persist(),closed=close(output);output=-1;
    int fd=open(MODULE_CLIENT_CLOSED,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);if(fd<0)return;
    struct {char magic[8];uint64_t nonce;int64_t status;uint32_t bytes,io_flags;} done;
    memcpy(done.magic,"MDONE002",8);done.nonce=MODULE_CLIENT_NONCE;done.status=error;done.bytes=sizeof(report);
    done.io_flags=(written?1u:0u)|(closed?2u:0u);
    if(write(fd,&done,sizeof(done))==(ssize_t)sizeof(done))fsync(fd);close(fd);
#endif
}
static void unknown(void){report.phase=4;report.error=-117;persist();for(;;)pause();}
static int command(unsigned index,unsigned op,const uint32_t args[4],const void*chunk){
    struct step*s=&report.stages[index];memset(s,0,sizeof(*s));
    report.step=index;report.phase=2;s->operation=op;
    s->request[0]=0x41720005u;s->request[1]=MODULE_CLIENT_OWNER+(++report.calls);
    s->request[2]=0x31444c4du;s->request[3]=op;
    for(unsigned i=0;i<4;i++)s->request[4+i]=args?args[i]:0;
    if(chunk)memcpy(s->request+6,chunk,8);
    s->attempted=1;
    /* Control transitions persist before sending. Chunk progress is batched;
     * an unknown current caller still owns static request/reply and DSO. */
    if((op!=2u&&op!=33u)||!(report.chunks&31u))if(persist())return -5;
    sender(0x900302d9u,s->request,32,0x4172,s->reply,64);s->returned=1;
    if(s->reply[0]!=0x41720001u||s->reply[1]!=s->request[1]||s->reply[2]!=0x32444c4du||s->reply[3]!=2u)unknown();
    s->valid=1;if(op!=2u&&op!=33u&&persist())return -5;
    return (int32_t)s->reply[4];
}
static void token(unsigned index,uint32_t*t){for(unsigned i=0;i<4;i++)t[i]=report.stages[index].reply[6+i];}
static void*work(void*unused){
    (void)unused;report.pid=getpid();
    int fd=open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC);if(fd<0){finish(-2);return 0;}
    ssize_t n=read(fd,report.boot,39);int closed=close(fd);
#if defined(MODULE_READ_FEATURE)||defined(MODULE_LOAD_FEATURE_ONLY)
    if(n!=37||closed||report.boot[36]!='\n'||memcmp(report.boot,MODULE_CLIENT_EXPECT_BOOT,36)){finish(-116);return 0;}
#else
    if(n!=37||closed||report.boot[36]!='\n'||!memcmp(report.boot,MODULE_CLIENT_OLD_BOOT,36)){finish(-116);return 0;}
#endif
    dl_iterate_phdr(find,0);if(matches!=1){finish(-2001);return 0;}
    unsigned(*get_switch)(void)=(void*)(base+PC_AP_GET_SWITCH_RVA);
    if(get_switch()!=1){finish(-16);return 0;}
    sender=(void*)(base+PC_AP_SENDER_RVA);
#ifdef MODULE_READ_FEATURE
    uint32_t args[4]={MODULE_FEATURE_OWNER,MODULE_FEATURE_NONCE,3,0};
    int status=command(0,36,args,0);if(status)goto done;
    const uint32_t*initial=report.stages[0].reply;
    if(initial[6]!=1u||initial[8]>64u||initial[7]!=2u||initial[9]!=MODULE_FEATURE_ACTIVE_MASK){status=-116;goto done;}
#ifdef MODULE_READ_FRAME_WATCH
    unsigned restore=initial[13]==0u;
    args[2]=restore?2u:3u;
#else
    unsigned restore=1;args[2]=2;
#endif
    status=command(1,36,args,0);if(status)goto done;
    if(report.stages[1].reply[7]!=(restore?3u:2u)||report.stages[1].reply[9]!=(restore?0u:MODULE_FEATURE_ACTIVE_MASK)){status=-116;goto done;}
    args[2]=3;status=command(2,36,args,0);if(status)goto done;
    const uint32_t*summary=report.stages[2].reply;
    if(summary[6]!=1u||summary[7]!=(restore?3u:2u)||summary[8]>64u||summary[9]!=(restore?0u:MODULE_FEATURE_ACTIVE_MASK)){status=-116;goto done;}
    for(unsigned i=0;i<summary[8];i++){
#ifdef MODULE_READ_FRAME_WATCH
        if(summary[8]>32u){status=-116;goto done;}
        for(unsigned part=0;part<2;part++){
            args[2]=4;args[3]=2*i+part;status=command(3+2*i+part,36,args,0);if(status)goto done;
            const uint32_t*r=report.stages[3+2*i+part].reply;
            if(r[6]!=i+1u||r[7]!=part){status=-116;goto done;}
        }
#else
        args[2]=4;args[3]=i;status=command(3+i,36,args,0);if(status)goto done;
        const uint32_t*r=report.stages[3+i].reply;
        if(r[6]!=i+1u||r[7]>1u||!r[14]){status=-116;goto done;}
#endif
    }
#ifdef MODULE_FRAME_DIAGNOSTICS
    for(unsigned page=0;page<5;page++){
        args[2]=5;args[3]=page;status=command(67+page,36,args,0);if(status)goto done;
    }
#endif
    status=summary[10]?-(int)summary[10]:0;
#else
#ifdef MODULE_LOAD_FEATURE_ONLY
    int status=0;uint32_t args[4];
#else
    int status=command(0,0,0,0);if(status)goto done;
    if(report.stages[0].reply[5]||report.stages[0].reply[7]||report.stages[0].reply[8]){status=-16;goto done;}
    status=command(1,4,0,0);if(status)goto done;
    if(report.stages[1].reply[14]!=1u){status=-19;goto done;}
    uint32_t args[4]={MODULE_CLIENT_OWNER,MODULE_CORE_BYTES,MODULE_CORE_INIT,MODULE_CORE_REQUEST};
    status=command(2,1,args,0);if(status)goto done;
    uint32_t code=report.stages[2].reply[7],state=report.stages[2].reply[8];
    if(!code||(code&4095u)||!state||report.stages[2].reply[5]!=1u){status=-116;goto done;}
    for(unsigned offset=0;offset<MODULE_CORE_BYTES;offset+=8){
        unsigned count=MODULE_CORE_BYTES-offset;if(count>8)count=8;
        unsigned char chunk[8]={0};memcpy(chunk,module_core_payload+offset,count);
        args[0]=MODULE_CLIENT_OWNER;args[1]=offset;args[2]=args[3]=0;
        status=command(3,2,args,chunk);if(status)goto done;
        const uint32_t*r=report.stages[3].reply;
        if(r[5]!=1||r[6]!=MODULE_CLIENT_OWNER||r[7]!=code||r[8]!=state||r[10]!=offset+count||
           memcmp(r+12,chunk,count)){status=-116;goto done;}
        report.upload_bytes+=count;report.readback_bytes+=count;report.chunks++;
    }
    args[0]=MODULE_CLIENT_OWNER;args[1]=args[2]=args[3]=0;
    status=command(4,3,args,0);if(status)goto done;
    if(report.stages[4].reply[5]!=4u){status=-116;goto done;}
#ifndef MODULE_RUNTIME_INSTALL_ONLY
    const uint32_t a[4]={11,71,1,65536},b[4]={22,72,2,16384},again[4]={11,73,1,65536};
    status=command(5,16,a,0);if(status)goto done;
    status=command(6,16,b,0);if(status)goto done;
    uint32_t ta[4],tb[4];token(5,ta);token(6,tb);
    status=command(7,17,ta,0);if(status)goto done;
    status=command(8,19,ta,0);if(status)goto done;
    status=command(9,20,ta,0);if(status!=-16){if(!status)status=-116;goto done;}
    status=command(10,18,ta,0);if(status)goto done;
    status=command(11,20,ta,0);if(status)goto done;
    status=command(12,21,tb,0);if(status)goto done;
    if(report.stages[12].reply[10]!=report.stages[6].reply[10]){status=-116;goto done;}
    status=command(13,19,tb,0);if(status)goto done;
    status=command(14,20,tb,0);if(status)goto done;
    status=command(15,16,again,0);if(status)goto done;
    token(15,ta);status=command(16,21,ta,0);if(status)goto done;
    if(report.stages[16].reply[10]!=report.stages[15].reply[10]||report.stages[16].reply[11]!=65536u||report.stages[16].reply[14]!=2u){status=-116;goto done;}
#endif
    status=command(17,0,0,0);
#endif /* MODULE_LOAD_FEATURE_ONLY */
#ifdef MODULE_FEATURE_BYTES
    if(status)goto done;
    status=command(18,22,0,0);if(status)goto done;
    if(report.stages[18].reply[6]!=2||report.stages[18].reply[7]>4096u||!report.stages[18].reply[9]){status=-116;goto done;}
    args[0]=MODULE_FEATURE_OWNER;args[1]=MODULE_FEATURE_NONCE;args[2]=MODULE_FEATURE_BYTES;args[3]=MODULE_FEATURE_STATE_BYTES;
    status=command(19,32,args,0);if(status)goto done;
    const uint32_t*begin=report.stages[19].reply;
    if(begin[6]!=MODULE_FEATURE_OWNER||begin[7]!=MODULE_FEATURE_NONCE||begin[8]!=2u||!begin[9]||!begin[12]){status=-116;goto done;}
    for(unsigned offset=0;offset<MODULE_FEATURE_BYTES;offset+=8){
        unsigned count=MODULE_FEATURE_BYTES-offset;if(count>8)count=8;
        unsigned char chunk[8]={0};memcpy(chunk,module_feature_payload+offset,count);
#ifdef MODULE_FEATURE_STATE_BIND_OFFSET
        if(offset<=MODULE_FEATURE_STATE_BIND_OFFSET&&MODULE_FEATURE_STATE_BIND_OFFSET+4u<=offset+count)
            memcpy(chunk+MODULE_FEATURE_STATE_BIND_OFFSET-offset,begin+12,4);
#endif
        args[0]=MODULE_FEATURE_OWNER;args[1]=offset;args[2]=args[3]=0;
        status=command(20,33,args,chunk);if(status)goto done;
        const uint32_t*r=report.stages[20].reply;
        if(r[6]!=MODULE_FEATURE_OWNER||r[7]!=MODULE_FEATURE_NONCE||r[8]!=2u||r[9]!=begin[9]||
           r[11]!=offset+count||memcmp(r+12,chunk,count)){status=-116;goto done;}
        report.upload_bytes+=count;report.readback_bytes+=count;report.chunks++;
    }
    args[0]=MODULE_FEATURE_OWNER;args[1]=MODULE_FEATURE_NONCE;args[2]=MODULE_FEATURE_INIT;args[3]=MODULE_FEATURE_REQUEST;
    status=command(21,34,args,0);if(status)goto done;
    if(report.stages[21].reply[8]!=4u||report.stages[21].reply[14]){status=-116;goto done;}
#ifdef MODULE_CONTROL_FEATURE
    args[2]=0;args[3]=0;
    status=command(22,36,args,0);if(status)goto done;
    const uint32_t *control=report.stages[22].reply;
    if(control[6]!=1u||control[7]||control[8]!=1u||control[9]!=500u||control[10]||control[11]||control[12]||control[13]||control[14]||control[15]){status=-116;goto done;}
    args[2]=3;args[3]=1;
    status=command(23,36,args,0);if(status)goto done;
    if(report.stages[23].reply[7]||report.stages[23].reply[15]!=7u){status=-116;goto done;}
    args[2]=0;args[3]=0;
    status=command(24,36,args,0);if(status)goto done;
    if(report.stages[24].reply[7]||report.stages[24].reply[15]!=7u){status=-116;goto done;}
#ifdef MODULE_CONTROL_PUBLISH
    const uint32_t offsets[4]={0,MODULE_CONTROL_REFERENCE,MODULE_CONTROL_ARBITRATION,MODULE_CONTROL_RELEASE};
    uint32_t directory=0;
    for(unsigned slot=0;slot<4;slot++){
        args[0]=MODULE_FEATURE_OWNER;args[1]=MODULE_FEATURE_NONCE;args[2]=slot;args[3]=offsets[slot];
        status=command(25+slot,37,args,0);if(status)goto done;
        const uint32_t *r=report.stages[25+slot].reply;
        uint32_t expected=(slot?begin[9]:begin[12])+offsets[slot];
        if(r[7]!=1u||r[8]!=56u||r[9]!=expected||(slot&&r[6]!=directory)){status=-116;goto done;}
        directory=r[6];
    }
    args[2]=5;args[3]=0;
    status=command(29,36,args,0);if(status)goto done;
    if(report.stages[29].reply[7]||report.stages[29].reply[15]!=127u){status=-116;goto done;}
    args[2]=0;
    status=command(30,36,args,0);if(status)goto done;
    const uint32_t *ready_control=report.stages[30].reply;
    if(ready_control[7]||ready_control[10]||ready_control[11]||ready_control[12]||ready_control[13]||ready_control[14]||ready_control[15]!=127u){status=-116;goto done;}
    status=command(31,0,0,0);
#else
    args[2]=3;
    status=command(25,36,args,0);if(status)goto done;
    if(report.stages[25].reply[7]||report.stages[25].reply[15]){status=-116;goto done;}
    args[2]=0;
    status=command(26,36,args,0);if(status)goto done;
    if(report.stages[26].reply[7]||report.stages[26].reply[10]||report.stages[26].reply[11]||report.stages[26].reply[13]||report.stages[26].reply[14]||report.stages[26].reply[15]){status=-116;goto done;}
    status=command(27,0,0,0);
#endif
#else
    args[2]=1;args[3]=0;
    status=command(22,36,args,0);if(status)goto done;
    if(report.stages[22].reply[6]!=1u||report.stages[22].reply[7]!=2u||report.stages[22].reply[9]!=MODULE_FEATURE_ACTIVE_MASK||report.stages[22].reply[10]){status=-116;goto done;}
    args[2]=3;
    status=command(23,36,args,0);if(status)goto done;
    if(report.stages[23].reply[7]!=2u||report.stages[23].reply[9]!=MODULE_FEATURE_ACTIVE_MASK||report.stages[23].reply[10]){status=-116;goto done;}
    status=command(24,0,0,0);
#endif
#endif
#endif /* MODULE_READ_FEATURE */
done:finish(status);return 0;
}
#ifdef MODULE_JOB_API
__attribute__((visibility("default"))) int camera_job_run_v1(const struct camera_job_sink *sink,uint64_t nonce){
    if(!sink||sink->abi!=CAMERA_JOB_ABI||sink->bytes!=sizeof(*sink)||!sink->publish||nonce!=MODULE_CLIENT_NONCE)return -116;
    job_sink=sink;
#else
__attribute__((constructor))static void start(void){
    output=open(MODULE_CLIENT_REPORT,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);if(output<0)return;
#endif
#ifdef MODULE_READ_FEATURE
#ifdef MODULE_READ_FRAME_WATCH
#ifdef MODULE_FRAME_DIAGNOSTICS
    memcpy(report.magic,"CPFRRD02",8);report.abi=2;
#else
    memcpy(report.magic,"CPFRRD01",8);report.abi=1;
#endif
#else
    memcpy(report.magic,"CPS1RD01",8);report.abi=1;
#endif
#elif defined(MODULE_CONTROL_PUBLISH)
    memcpy(report.magic,"CPFULL01",8);report.abi=1;
#elif defined(MODULE_CONTROL_FEATURE)
    memcpy(report.magic,"CPCTRL01",8);report.abi=1;
#elif defined(MODULE_LOAD_FEATURE_ONLY)
    memcpy(report.magic,"CPFTLD01",8);report.abi=1;
#elif defined(MODULE_FEATURE_BYTES)
    memcpy(report.magic,"CPMODL03",8);report.abi=3;
#else
    memcpy(report.magic,"CPMODL02",8);report.abi=2;
#endif
    report.bytes=sizeof(report);report.nonce=MODULE_CLIENT_NONCE;
#ifdef MODULE_JOB_API
    if(persist())return -5;
    work(0);
    return report.error;
#else
    if(persist()){close(output);output=-1;return;}
    pthread_t thread;int result=pthread_create(&thread,0,work,0);
    if(result){finish(-result);return;}pthread_detach(thread);
#endif
}
