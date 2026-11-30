#include "cp_feature_loader.h"
typedef __UINTPTR_TYPE__ P;
static int failed(struct cp_feature_slot*s,int error){s->phase=CP_FEATURE_FAULT;s->error=error;return error;}
static struct cp_feature_slot*find(struct cp_feature_loader*l,hr_u32 owner){
    for(hr_u32 i=0;i<l->capacity;i++)if(l->slots[i].phase&&l->slots[i].owner==owner)return l->slots+i;
    return 0;
}
static void report(const struct cp_feature_slot*s,hr_u32*out){
    out[6]=s->owner;out[7]=s->nonce;out[8]=s->phase;out[9]=s->code_region.base;
    out[10]=s->publication.payload_bytes;out[11]=s->publication.copied;
    out[12]=s->state_region.base;out[13]=s->state_bytes;
    out[14]=s->publication.references;out[15]=(hr_u32)s->error;
}
int cp_feature_loader_request(struct cp_feature_loader*l,const hr_u32*m,hr_u32*out){
    hr_u32 operation=m[3],owner=m[4];
    if(operation<32u||operation>36u||!owner)return -22;
    struct cp_feature_slot*s=find(l,owner);int status=0;
    if(operation==32u){
        if(s)return -17;
        if(!m[5]||!m[6]||m[6]>65536u||!m[7]||m[7]>65536u)return -22;
        for(hr_u32 i=0;i<l->capacity;i++)if(!l->slots[i].phase){s=l->slots+i;break;}
        if(!s)return -28;
        s->owner=owner;s->nonce=m[5];s->state_bytes=m[7];s->phase=CP_FEATURE_ALLOCATING;
        hr_u32 pages=(m[6]+4095u)&~4095u;
        status=cp_heap_region_command(&s->code_region,l->operations->heap,CP_HEAP_RESERVE,s->nonce,pages,4096);
        if(!status)status=cp_heap_region_command(&s->state_region,l->operations->heap,CP_HEAP_RESERVE,s->nonce,(m[7]+15u)&~15u,16);
        if(!status){
            volatile unsigned char*p=(void*)(P)s->state_region.base;
            for(hr_u32 i=0;i<s->state_bytes;i++)p[i]=0;
            status=cp_code_begin(&s->publication,&s->code_region,l->operations,s->nonce,m[6],15);
        }
        if(status)failed(s,status);else s->phase=CP_FEATURE_UPLOADING;
    }else{
        if(!s)return -2;
        if(operation!=33u&&m[5]!=s->nonce)return -116;
        if(operation==33u){
            if(s->phase!=CP_FEATURE_UPLOADING)return -16;
            hr_u32 count=s->publication.payload_bytes-s->publication.copied;
            if(count>8u)count=8u;
            status=cp_code_write(&s->publication,m[5],m+6,count);
            report(s,out);
            if(!status){
                const volatile unsigned char*p=(void*)(P)(s->code_region.base+m[5]);
                out[12]=0;out[13]=0;
                for(hr_u32 i=0;i<count;i++)out[12+i/4]|=(hr_u32)p[i]<<(8u*(i%4));
            }
            return status;
        }
        if(operation==34u){
            if(s->phase!=CP_FEATURE_UPLOADING)return -16;
            if((m[6]&3u)||(m[7]&3u)||m[6]>=s->publication.payload_bytes||m[7]>=s->publication.payload_bytes)return -22;
            status=cp_code_seal(&s->publication);
            if(!status){
                s->phase=CP_FEATURE_INITIALIZING;s->init_offset=m[6];s->request_offset=m[7];
                hr_u32 entry;status=cp_code_enter(&s->publication,s->init_offset,&entry);
                if(!status){
                    s->state_region.published=1;
                    int(*initialize)(void*)=(void*)(P)entry;
                    status=initialize((void*)(P)s->state_region.base);
                    cp_code_leave(&s->publication);
                }
            }
            if(status)failed(s,status);else s->phase=CP_FEATURE_READY;
        }else if(operation==36u){
            if(s->phase!=CP_FEATURE_READY)return -16;
            hr_u32 entry;status=cp_code_enter(&s->publication,s->request_offset,&entry);
            if(!status){
                int(*request)(void*,const hr_u32*,hr_u32*)=(void*)(P)entry;
                status=request((void*)(P)s->state_region.base,m,out);
                cp_code_leave(&s->publication);
            }
            /* Feature-specific reply words belong to the feature. */
            return status;
        }
    }
    report(s,out);return status;
}
