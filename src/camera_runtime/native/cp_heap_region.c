#include "cp_heap_region.h"
typedef __UINTPTR_TYPE__ hr_ptr;
_Static_assert(sizeof(void*)==4,"CP allocation ABI requires ARM32");
static int zero(const struct cp_heap_region *s){
    const hr_u32 *p=(const hr_u32 *)s;
    for(hr_u32 i=0;i<24;i++)if(p[i])return 0;
    return 1;
}
static int valid(const struct cp_heap_region *s){
    if(s->magic!=CP_HEAP_MAGIC||s->abi!=1u||s->phase>CP_HEAP_UNCERTAIN)return 0;
    for(hr_u32 i=0;i<8;i++)if(s->reserved[i])return 0;
    return 1;
}
static int check(const struct cp_heap_region *s,const struct cp_heap_operations *ops){
    if(!s->raw||!s->base||!s->bytes||s->alignment<16u||s->alignment>65536u||
       (s->alignment&(s->alignment-1u))||(s->base&(s->alignment-1u))||
       s->raw>0xffffffffu-s->allocation_bytes||
       s->raw>0xfffffff0u||s->base<s->raw+16u||s->base>0xffffffffu-s->bytes||
       s->base+s->bytes>0xfffffff0u||s->base+s->bytes+16u>s->raw+s->allocation_bytes)return -117;
    if(!*ops->root||*ops->root!=s->heap_root)return -116;
    const volatile hr_u32 *head=(const void *)(hr_ptr)(s->base-16u);
    const volatile hr_u32 *tail=(const void *)(hr_ptr)(s->base+s->bytes);
    for(hr_u32 i=0;i<4;i++){
        hr_u32 value=s->stamp^(0x9e3779b9u*i);
        if(head[i]!=value||tail[i]!=~value)return -117;
    }
    return 0;
}
int cp_heap_region_command(struct cp_heap_region *s,const struct cp_heap_operations *ops,
    hr_u32 operation,hr_u32 nonce,hr_u32 bytes,hr_u32 alignment){
    if(!s||!ops||!ops->root||!ops->allocate||!ops->release||!nonce||operation>CP_HEAP_RELEASE)return -22;
    if(!s->magic){
        if(!zero(s))return -117;
        if(operation==CP_HEAP_QUERY)return 0;
        if(operation!=CP_HEAP_RESERVE)return -2;
    }else{
        if(!valid(s))return -117;
        if(operation!=CP_HEAP_RESERVE&&s->nonce!=nonce)return -116;
    }
    if(operation==CP_HEAP_QUERY){
        if(s->phase==CP_HEAP_HELD)return check(s,ops);
        return s->phase==CP_HEAP_UNCERTAIN?-117:0;
    }
    if(operation==CP_HEAP_RESERVE){
        if(s->magic&&s->phase!=CP_HEAP_RELEASED)return -16;
        if(s->magic&&s->nonce==nonce)return -114;
        if(bytes<16u||bytes>1048576u||alignment<16u||alignment>65536u||
           (alignment&(alignment-1u))||(bytes&(alignment-1u)))return -22;
        if(!*ops->root)return -19;
        if(s->generation==0xffffffffu||s->alloc_calls==0xffffffffu)return -75;
        s->magic=CP_HEAP_MAGIC;s->abi=1;s->phase=CP_HEAP_ALLOCATING;
        s->nonce=nonce;s->generation++;s->error=0;s->bytes=bytes;s->alignment=alignment;
        s->allocation_bytes=bytes+alignment+32u;s->heap_root=*ops->root;s->alloc_calls++;
        s->raw=(hr_u32)(hr_ptr)ops->allocate(s->allocation_bytes);
        if(!s->raw){s->phase=CP_HEAP_FAILED;s->error=-12;return -12;}
        if(s->raw>0xffffffffu-s->allocation_bytes){s->phase=CP_HEAP_UNCERTAIN;s->error=-117;return -117;}
        s->base=(s->raw+16u+alignment-1u)&~(alignment-1u);
        s->stamp=nonce^s->base^bytes^CP_HEAP_MAGIC;
        volatile hr_u32 *head=(void *)(hr_ptr)(s->base-16u),*tail=(void *)(hr_ptr)(s->base+bytes);
        for(hr_u32 i=0;i<4;i++){
            hr_u32 value=s->stamp^(0x9e3779b9u*i);head[i]=value;tail[i]=~value;
        }
        s->error=check(s,ops);s->phase=s->error?CP_HEAP_UNCERTAIN:CP_HEAP_HELD;
        return s->error;
    }
    if(s->published)return -16;
    if(s->phase==CP_HEAP_FAILED&&!s->raw){s->phase=CP_HEAP_RELEASED;s->error=0;return 0;}
    if(s->phase!=CP_HEAP_HELD)return -16;
    int status=check(s,ops);
    if(status){s->phase=CP_HEAP_UNCERTAIN;s->error=status;return status;}
    if(s->free_calls==0xffffffffu)return -75;
    s->phase=CP_HEAP_RELEASING;s->free_calls++;
    ops->release((void *)(hr_ptr)s->raw);
    s->raw=0;s->base=0;s->published=0;s->phase=CP_HEAP_RELEASED;s->error=0;
    return 0;
}
