/* One fixed SDK-loaded transaction. No USB,firmware write or automatic
 * high-code admission. Binding/core own all asynchronous code and storage;
 * this temporary initializer retains no worker or callback reference. */
#define _GNU_SOURCE
#include "native_bootstrap.h"
#include "pc_boot_profile.private.h"
#include <dlfcn.h>
#include <link.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
static struct pc_sdk_report report;
static unsigned entered;
static void *temporary_module;
static int owner(void *module,void *symbol){
    struct link_map *map=0;Dl_info info;
    return symbol&&!dlinfo(module,RTLD_DI_LINKMAP,&map)&&map&&dladdr(symbol,&info)&&
        (uintptr_t)info.dli_fbase==(uintptr_t)map->l_addr;
}
static int retained(void *module){
    struct link_map *map=0;if(dlinfo(module,RTLD_DI_LINKMAP,&map)||!map)return 0;
    for(unsigned i=0;i<256&&map->l_ld[i].d_tag!=DT_NULL;i++)
        if(map->l_ld[i].d_tag==DT_FLAGS_1)return !!(map->l_ld[i].d_un.d_val&DF_1_NODELETE);
    return 0;
}
static int verified(void){
    int fd=open(PC_BOOT_BINDING_PATH,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)return -1;
    struct stat st;uint64_t hash=14695981039346656037ull;size_t bytes=0;unsigned char buffer[4096];
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=1||st.st_size!=PC_BOOT_BINDING_BYTES){close(fd);return -1;}
    for(;;){ssize_t n=read(fd,buffer,sizeof(buffer));if(n<0){close(fd);return -1;}if(!n)break;
        bytes+=(size_t)n;for(ssize_t i=0;i<n;i++)hash=(hash^buffer[i])*1099511628211ull;}
    if(bytes!=PC_BOOT_BINDING_BYTES||hash!=PC_BOOT_BINDING_FNV){close(fd);return -1;}return fd;
}
static int work(void){
    void *module;
    if(PC_BOOT_OPERATION==1||PC_BOOT_OPERATION==9){
        int fd=verified();if(fd<0)return -3001;
        char path[64];snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
        /* Permanently retain this one descriptor,including load failures. */
        module=dlopen(path,RTLD_NOW|RTLD_LOCAL);
    }else module=dlopen("a7c2-precapture-binding.so",RTLD_NOW|RTLD_LOCAL|RTLD_NOLOAD);
    if(!module)return -3002;
    uint64_t (*profile)(void)=dlsym(module,"precapture_binding_profile");
    int (*query)(struct pc_binding_report *)=dlsym(module,"precapture_binding_query");
    if(!owner(module,(void *)profile)||!owner(module,(void *)query)||!retained(module)||profile()!=PC_BOOT_BINDING_PROFILE)return -3003;
    temporary_module=module;
    if(PC_BOOT_OPERATION>=6&&PC_BOOT_OPERATION<=9){
        int (*menu)(uint64_t,uint32_t,struct pc_menu_entry_report *)=dlsym(module,"precapture_binding_menu");
        if(!owner(module,(void *)menu))return -3003;
        uint32_t op=PC_BOOT_OPERATION==6?1:PC_BOOT_OPERATION==7?3:PC_BOOT_OPERATION==8?2:0;
        report.called=1;return menu(PC_BOOT_NONCE,op,&report.menu);
    }
    if(PC_BOOT_OPERATION==1){
        int (*attach)(const char *,uint64_t,struct pc_binding_report *)=dlsym(module,"precapture_binding_attach");
        if(!owner(module,(void *)attach))return -3003;
        report.called=1;return attach(PC_BOOT_CORE_PATH,PC_BOOT_NONCE,&report.binding);
    }
    int r=query(&report.binding);if(r||report.binding.nonce!=PC_BOOT_NONCE)return -3004;
    if(PC_BOOT_OPERATION==2||PC_BOOT_OPERATION==3){
        const char *name=PC_BOOT_OPERATION==2?"precapture_binding_prepare":"precapture_binding_confirm";
        int (*control)(uint64_t,struct pc_binding_report *)=dlsym(module,name);
        if(!owner(module,(void *)control))return -3003;
        report.called=1;return control(PC_BOOT_NONCE,&report.binding);
    }
    if(PC_BOOT_OPERATION==4){report.called=1;return r;}
    if(PC_BOOT_OPERATION==5){
        int (*trace)(struct pc_trace_view *,struct pc_trace_record *,uint32_t)=dlsym(module,"precapture_binding_trace");
        if(!owner(module,(void *)trace))return -3003;
        report.called=1;return trace(&report.trace,report.records,PC_TRACE_CAPACITY);
    }
    return -3005;
}
__attribute__((constructor)) static void precapture_sdk_constructor(void){
    if(__atomic_exchange_n(&entered,1,__ATOMIC_ACQ_REL))return;
    /* Consume the unique report name BEFORE any load/call. Never overwrite
     * evidence or repeat an operation after an unknown host observation. */
    int fd=open(PC_BOOT_REPORT_PATH,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);if(fd<0)return;
    memcpy(report.magic,"PCBOOT03",8);report.abi=3;report.operation=PC_BOOT_OPERATION;report.nonce=PC_BOOT_NONCE;
    /* The host publishes this exact SDK temporary module only after the
     * prior transaction is terminal. Remove this module's fixed staging
     * name,as the existing Sony SDK workers do;never remove aux modules. */
    report.status=unlink(PC_BOOT_SELF_PATH)?-3007:work();
    if(temporary_module&&dlclose(temporary_module))report.status=-3006;
    const unsigned char *p=(void *)&report;size_t done=0;
    while(done<sizeof(report)){ssize_t n=write(fd,p+done,sizeof(report)-done);if(n<=0)break;done+=(size_t)n;}
    fsync(fd);close(fd);
}
