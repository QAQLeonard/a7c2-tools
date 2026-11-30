/* Retained auxiliary DSO. Only three pre-capture prohibition callbacks are
 * published; the stock range cache and all other callbacks remain owned by
 * their original providers. The temporary launcher must remain unloadable. */
#define _GNU_SOURCE
#include "native_menu_availability.h"
#include "native_ap_binding.h"
#include "precapture_module.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <link.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include "pc_binding_profile.private.h"
#include "permission_guards.h"
#include "availability_profile.h"
typedef int (*module_fn)(unsigned,unsigned,const void*,unsigned,void*,unsigned);
static module_fn core_call;
static uintptr_t base,original[3];
static unsigned ready,matches;
static unsigned prohibited(unsigned kind){
    unsigned phase;
    if(!__atomic_load_n(&ready,__ATOMIC_ACQUIRE))return ((unsigned(*)(void))original[kind])();
    if(!core_call||core_call(PC_MODULE_ABI,PC_MODULE_NATIVE_PHASE_FAST,0,0,&phase,sizeof(phase))!=1)return 1;
    unsigned native=((unsigned(*)(void))original[kind])();
    if(native)return native;
    return pc_menu_availability_prohibited(phase,kind);
}
static unsigned entry(void){return prohibited(PC_UI_ENTRY);}
static unsigned off(void){return prohibited(PC_UI_OFF);}
static unsigned on(void){return prohibited(PC_UI_ON);}
static const uintptr_t target_rva[3]={0x59e41b0,0x5a50f58,0x5a51010};
static const uintptr_t original_rva[3]={0x1bcfc18,0x1bcfc88,0x1bcfc50};
static int protection(uintptr_t address){
    FILE*f=fopen("/proc/self/maps","r");if(!f)return -1;
    char line[512],perm[5];unsigned long lo,hi;int result=-1;
    while(fgets(line,sizeof(line),f)){
        if(sscanf(line,"%lx-%lx %4s",&lo,&hi,perm)!=3||address<lo||address+4096>hi)continue;
        if(perm[0]=='r'&&perm[2]=='-'&&perm[3]=='p')result=perm[1]=='w'?3:perm[1]=='-'?1:-1;
        break;
    }
    fclose(f);return result;
}
static int owner(void*h,void*symbol){
    struct link_map*map=0;Dl_info info;
    return symbol&&!dlinfo(h,RTLD_DI_LINKMAP,&map)&&map&&dladdr(symbol,&info)&&
        (uintptr_t)info.dli_fbase==(uintptr_t)map->l_addr;
}
static int retained(void*h){
    struct link_map*map=0;if(dlinfo(h,RTLD_DI_LINKMAP,&map)||!map)return 0;
    for(unsigned i=0;i<256&&map->l_ld[i].d_tag!=DT_NULL;i++)
        if(map->l_ld[i].d_tag==DT_FLAGS_1)return !!(map->l_ld[i].d_un.d_val&DF_1_NODELETE);
    return 0;
}
static int find(struct dl_phdr_info*p,size_t n,void*x){
    (void)n;(void)x;
    for(unsigned i=0;i<p->dlpi_phnum;i++){
        const ElfW(Phdr)*s=p->dlpi_phdr+i;
        if(s->p_type==PT_LOAD&&(s->p_flags&5)==5&&PC_AP_FINISH_RVA>=s->p_vaddr&&
           PC_AP_FINISH_RVA+64<=s->p_vaddr+s->p_memsz&&
           !memcmp((void*)(p->dlpi_addr+PC_AP_FINISH_RVA),pc_ap_finish_words,64)){
            base=p->dlpi_addr;matches++;
        }
    }
    return 0;
}
static int qualify(unsigned row,unsigned installed,const uintptr_t *replacement){
    unsigned char expected[184];memcpy(expected,guards[row].bytes,sizeof(expected));
    for(unsigned k=0;k<sizeof(relocations)/sizeof(relocations[0]);k++){
        if(relocations[k].row!=row)continue;
        uintptr_t value=base+relocations[k].value;
        memcpy(expected+relocations[k].offset,&value,sizeof(value));
    }
    expected[guards[row].offset]=1;expected[guards[row].offset+1]=0;
    if(installed)for(unsigned i=0;i<3;i++){
        if(target_rva[i]>=guards[row].rva&&target_rva[i]+8<=guards[row].rva+sizeof(expected))
            memcpy(expected+target_rva[i]-guards[row].rva,replacement+i,8);
    }
    return !memcmp((void*)(base+guards[row].rva),expected,sizeof(expected));
}
#ifndef PC_AVAIL_TEST
__attribute__((constructor))
#endif
static void install(void){
    int fd=open(PC_AVAIL_REPORT,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return;
#ifndef PC_AVAIL_OFFLINE_FIXTURE
    dprintf(fd,"AVAILABILITY WITHDRAWN_AFTER_PHYSICAL_DISPLAY_FAULT status=-95\n");
    fsync(fd);close(fd);return;
#endif
    int status=-1;unsigned attempts=0,completed=0,page_count=0,opened=0,restored=0;
    uintptr_t pages[3],replacement[3]={(uintptr_t)entry,(uintptr_t)off,(uintptr_t)on};
    dl_iterate_phdr(find,0);if(matches!=1){status=-2;goto end;}
    for(unsigned i=0;i<3;i++)original[i]=base+original_rva[i];
    void*b=dlopen("a7c2-precapture-binding.so",RTLD_NOW|RTLD_NOLOAD|RTLD_LOCAL);
    void*c=dlopen("a7c2-precapture.so",RTLD_NOW|RTLD_NOLOAD|RTLD_LOCAL);
    if(!b||!c||!retained(b)||!retained(c)){status=-3;goto end;}
    int(*query)(struct pc_binding_report*)=dlsym(b,"precapture_binding_query");
    core_call=dlsym(c,"precapture_module_call");struct pc_binding_report br;unsigned phase;
    if(!owner(b,(void*)query)||!owner(c,(void*)core_call)||query(&br)||br.phase!=PC_BIND_ARMED||
       br.status||br.nonce!=PC_AVAIL_NONCE||core_call(1,PC_MODULE_NATIVE_PHASE_FAST,0,0,&phase,4)!=1||
       phase!=PC_NATIVE_OFF){status=-4;goto end;}
    for(unsigned i=0;i<29;i++)if(!qualify(i,0,replacement)){status=-5;goto end;}
    for(unsigned i=0;i<3;i++){
        if(*(uintptr_t*)(base+target_rva[i])!=original[i]){status=-6;goto end;}
        uintptr_t page=(base+target_rva[i])&~(uintptr_t)4095;unsigned j=0;
        while(j<page_count&&pages[j]!=page)j++;
        if(j==page_count){if(protection(page)!=1){status=-7;goto end;}pages[page_count++]=page;}
    }
    if(dprintf(fd,"AVAILABILITY INTENT pid=%u phase=%u fields=3 nonce=%llu\n",
       (unsigned)getpid(),phase,(unsigned long long)PC_AVAIL_NONCE)<0||fsync(fd)){status=-8;goto end;}
    for(unsigned i=0;i<page_count;i++){
        if(mprotect((void*)pages[i],4096,PROT_READ|PROT_WRITE)){status=-9;goto end;}
        opened++;if(protection(pages[i])!=3){status=-10;goto end;}
    }
    for(unsigned i=0;i<3;i++){
        uintptr_t expected=original[i];attempts++;
        if(!__atomic_compare_exchange_n((uintptr_t*)(base+target_rva[i]),&expected,replacement[i],0,
           __ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST)){status=-11;goto end;}
        completed++;
    }
    for(unsigned i=0;i<29;i++)if(!qualify(i,1,replacement)){status=-12;goto end;}
    status=0;
end:
    for(unsigned i=0;i<opened;i++){
        if(!mprotect((void*)pages[i],4096,PROT_READ)&&protection(pages[i])==1)restored++;
        else status=-13;
    }
    if(!status)__atomic_store_n(&ready,1,__ATOMIC_RELEASE);
    dprintf(fd,"AVAILABILITY DONE status=%d attempts=%u completed=%u opened=%u restored=%u ready=%u\n",
        status,attempts,completed,opened,restored,ready);
    if(ready){
        uintptr_t facade=*(uintptr_t*)(base+0x5b56f28)+16;
        unsigned(*native_prohibited)(void*,unsigned)=(void*)(base+0x1b63b88);
        dprintf(fd,"CONTROLLER_PROHIBITED entry=%u off=%u on=%u\n",entry(),off(),on());
        dprintf(fd,"NATIVE_SWITCH_PROHIBITED off=%u on=%u\n",
            native_prohibited(&facade,925),native_prohibited(&facade,926));
    }
    fsync(fd);close(fd);
    /* Core/binding handles and this NODELETE DSO are intentionally retained.
     * A partially published callback delegates to its qualified original. */
}
