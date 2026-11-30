/* Fixed ingress only. Code and registry state come from native malloc;
 * all cache, MMU, TLB and cross-core work calls original Sony functions.
 * No sensor/capture/reference hooks are installed here. */
typedef unsigned int u32;
typedef __UINTPTR_TYPE__ P;
#include "cp_module_bootstrap_profile.h"
struct boot_state {u32 phase,nonce,raw,code,bytes,pages,copied,data,init,dispatch,physical,attributes,probed;int error;u32 dacr;};
_Static_assert(sizeof(struct boot_state)<=96,"Fixed bootstrap state ownership");
static int sync_code(struct boot_state*s){
    int(*physical)(u32,u32*)=(void*)(P)0x611b00u;
    int(*attributes)(u32,u32*)=(void*)(P)0x611ddcu;
    int(*protect)(void*,u32,u32,u32,u32,int)=(void*)(P)0x61b380u;
    void(*clean)(u32,u32)=(void*)(P)0x61207cu;
    int(*tlb)(u32,u32,u32)=(void*)(P)0x611f8cu;
    int(*smp)(void(*)(u32,u32),u32,u32,u32)=(void*)(P)0x614348u;
    for(u32 offset=0;offset<s->pages;offset+=4096u){
        u32 pa,flags;
        if(physical(s->code+offset,&pa)||attributes(s->code+offset,&flags))return -19;
        if(!offset){s->physical=pa;s->attributes=flags;}
        if(pa!=s->physical+offset||flags!=s->attributes||(flags&3u))return -116;
    }
    s->phase=3;clean(s->code,s->pages);
    int status=protect((void*)(P)0x1a93d44u,s->code,s->pages,s->attributes|3u,1u,-1);
    if(status)return status;
    status=tlb(s->code,s->pages,15u);if(status)return status;
    status=smp((void*)(P)0x61202cu,s->code,s->pages,15u);if(status)return status;
    u32 dacr;__asm__ volatile("mrc p15,0,%0,c3,c0,0":"=r"(dacr));s->dacr=dacr;
    const u32*table=*(const u32*const*)(P)0x1a93d44u;
    for(u32 offset=0;offset<s->pages;offset+=4096u){
        u32 pa,flags;
        if(physical(s->code+offset,&pa)||attributes(s->code+offset,&flags)||
           pa!=s->physical+offset||flags!=(s->attributes|3u))return -116;
        u32 domain=(table[(s->code+offset)>>20]>>5)&15u;
        if(((dacr>>(2u*domain))&3u)!=1u)return -95;
    }
    return 0;
}
__attribute__((visibility("default")))
int cp_module_bootstrap(const void*root,const u32*m){
    int(*original)(const void*,const void*)=(void*)(P)0x4b3e91u;
    if(m[0]!=0x41720005u)return original(root,m);
    u32(*length)(const void*)=(void*)(P)0xbec28fu;
    u32(*origin)(const void*)=(void*)(P)0xbec02bu;
    int(*reply)(const void*,u32,u32)=(void*)(P)0x8daa15u;
    u32 bytes=length(m),source=origin(m);
    if((P)root!=0x1a52b38u||source!=0x80020002u||bytes!=32u)return -22;
    struct boot_state*s=(void*)(P)CP_MODULE_BOOT_STATE;
    int status=-22;u32 op=m[3];
    if(m[2]==0x31444c4du){
        if(!op)status=0;
        else if(op==4u&&!s->phase){
            int(*smp)(void(*)(u32,u32),u32,u32,u32)=(void*)(P)0x614348u;
            status=smp((void*)(P)0x61c13cu,0,0,15u);if(!status)s->probed=1;
        }else if(op==1u&&!s->phase&&s->probed&&m[4]&&m[5]&&m[5]<=65536u&&
                 !(m[6]&3u)&&!(m[7]&3u)&&m[6]<m[5]&&m[7]<m[5]){
            void*(*allocate)(u32)=(void*)(P)0x618aecu;
            s->phase=1;s->nonce=m[4];s->bytes=m[5];s->pages=(m[5]+4095u)&~4095u;
            s->init=m[6];s->dispatch=m[7];s->raw=(u32)(P)allocate(s->pages+4096u);
            s->data=(u32)(P)allocate(4096u);status=-12;
            if(s->raw&&s->data){s->code=(s->raw+4095u)&~4095u;status=0;}
        }else if(op==2u&&s->phase==1u&&m[4]==s->nonce&&m[5]==s->copied&&s->copied<s->bytes){
            u32 count=bytes-24u;if(count>s->bytes-s->copied)count=s->bytes-s->copied;
            volatile unsigned char*target=(void*)(P)(s->code+s->copied);const unsigned char*input=(const void*)(m+6);
            for(u32 i=0;i<count;i++)target[i]=input[i];s->copied+=count;status=0;
        }else if(op==3u&&s->phase==1u&&m[4]==s->nonce&&s->copied==s->bytes){
            status=sync_code(s);
            if(!status){int(*initialize)(void*)=(void*)(P)(s->code+s->init);status=initialize((void*)(P)s->data);}
            if(!status){__asm__ volatile("dmb sy" ::: "memory");s->phase=4;}
        }
    }
    if(status&&status!=-22){s->error=status;s->phase=5;}
    u32 out[16];out[0]=0x41720001u;out[1]=m[1];out[2]=0x32444c4du;out[3]=2;
    out[4]=(u32)status;out[5]=s->phase;out[6]=s->nonce;out[7]=s->code;
    out[8]=s->data;out[9]=s->bytes;out[10]=s->copied;out[11]=s->pages;
    out[12]=s->physical;out[13]=s->attributes;out[14]=s->phase==4u?s->dacr:s->probed;out[15]=(u32)s->error;
    if(op==2u&&!status){
        const volatile u32*readback=(void*)(P)(s->code+m[5]);
        out[12]=readback[0];out[13]=m[5]+4u<s->bytes?readback[1]:0;
    }
    if(m[2]==0x31444c4du&&op>=16u&&s->phase==4u){
        int(*dispatch)(void*,const u32*,u32*)=(void*)(P)(s->code+s->dispatch);
        out[4]=(u32)dispatch((void*)(P)s->data,m,out);
    }
    return reply(out,sizeof(out),source)?-5:1;
}
