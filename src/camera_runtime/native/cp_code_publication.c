#include "cp_code_publication.h"
typedef __UINTPTR_TYPE__ cp_ptr;
static int fail(struct cp_code_publication *p,int error){p->error=error;p->phase=CP_CODE_FAULT;return error;}
static int mappings(struct cp_code_publication *p,hr_u32 flags,int capture){
    for(hr_u32 offset=0;offset<p->page_bytes;offset+=4096u){
        struct cp_code_mapping mapping;
        int status=p->operations->mapping(p->lease->base+offset,&mapping);
        if(status)return status;
        if(!offset&&capture){
            p->physical=mapping.physical;p->data_flags=mapping.flags;
            if(p->data_flags&3u)return -116;
            flags=p->data_flags;
        }
        if(mapping.physical!=p->physical+offset||(mapping.physical&4095u)||mapping.flags!=flags)return -116;
    }
    return 0;
}
int cp_code_begin(struct cp_code_publication *p,struct cp_heap_region *lease,const struct cp_code_operations *ops,
    hr_u32 nonce,hr_u32 bytes,hr_u32 mask){
    if(!p||!lease||!ops||!ops->heap||!ops->mapping||!ops->clean||!ops->protect||!ops->tlb||!ops->instructions)return -22;
    if(p->phase!=CP_CODE_EMPTY&&p->phase!=CP_CODE_RELEASED)return -16;
    if(!bytes||bytes>1048576u||!mask||(mask&~15u)||lease->nonce!=nonce||lease->phase!=CP_HEAP_HELD||lease->published)return -22;
    hr_u32 pages=(bytes+4095u)&~4095u;
    if((lease->base&4095u)||pages>lease->bytes)return -22;
    int status=cp_heap_region_command(lease,ops->heap,CP_HEAP_QUERY,nonce,0,0);
    if(status)return status;
    p->lease=lease;p->operations=ops;p->nonce=nonce;p->payload_bytes=bytes;p->page_bytes=pages;
    p->copied=0;p->core_mask=mask;p->references=0;p->error=0;p->physical=0;
    status=mappings(p,0,1);if(status)return fail(p,status);
    lease->published=1;p->phase=CP_CODE_WRITING;return 0;
}
int cp_code_write(struct cp_code_publication *p,hr_u32 offset,const void *source,hr_u32 bytes){
    if(p->phase!=CP_CODE_WRITING)return -16;
    if(!source||!bytes||offset!=p->copied||bytes>p->payload_bytes-p->copied)return -22;
    volatile unsigned char *target=(void*)(cp_ptr)(p->lease->base+offset);const unsigned char *input=source;
    for(hr_u32 i=0;i<bytes;i++)target[i]=input[i];
    p->copied+=bytes;return 0;
}
int cp_code_seal(struct cp_code_publication *p){
    if(p->phase!=CP_CODE_WRITING||p->copied!=p->payload_bytes)return -16;
    int status=mappings(p,p->data_flags,0);if(status)return fail(p,status);
    p->phase=CP_CODE_CLEANING;p->operations->clean(p->lease->base,p->page_bytes);
    p->phase=CP_CODE_MAPPING;status=p->operations->protect(p->lease->base,p->page_bytes,p->data_flags|3u);
    if(status)return fail(p,status);
    p->phase=CP_CODE_TLB;status=p->operations->tlb(p->lease->base,p->page_bytes,p->core_mask);
    if(status)return fail(p,status);
    p->phase=CP_CODE_INSTRUCTION;status=p->operations->instructions(p->lease->base,p->page_bytes,p->core_mask);
    if(status)return fail(p,status);
    status=mappings(p,p->data_flags|3u,0);if(status)return fail(p,status);
    __asm__ volatile("dmb sy" ::: "memory");p->phase=CP_CODE_READY;return 0;
}
int cp_code_enter(struct cp_code_publication *p,hr_u32 offset,hr_u32 *entry){
    if(p->phase!=CP_CODE_READY)return -16;
    if(!entry||(offset&3u)||offset>=p->payload_bytes)return -22;
    if(p->references==0xffffffffu)return -75;
    p->references++;*entry=p->lease->base+offset;return 0;
}
int cp_code_leave(struct cp_code_publication *p){
    if(!p->references)return -22;
    p->references--;return 0;
}
int cp_code_drain(struct cp_code_publication *p){
    if(p->phase!=CP_CODE_READY&&p->phase!=CP_CODE_WRITING)return -16;
    p->phase=CP_CODE_DRAINING;return 0;
}
int cp_code_release(struct cp_code_publication *p){
    if(p->phase!=CP_CODE_DRAINING||p->references)return -16;
    struct cp_code_mapping current;
    int status=p->operations->mapping(p->lease->base,&current);if(status)return fail(p,status);
    if(current.physical!=p->physical)return fail(p,-116);
    if(current.flags==(p->data_flags|3u)){
        p->phase=CP_CODE_RESTORING;
        status=p->operations->protect(p->lease->base,p->page_bytes,p->data_flags);
        if(status)return fail(p,status);
        status=p->operations->tlb(p->lease->base,p->page_bytes,p->core_mask);
        if(status)return fail(p,status);
    }else if(current.flags!=p->data_flags)return fail(p,-116);
    status=mappings(p,p->data_flags,0);if(status)return fail(p,status);
    p->lease->published=0;
    status=cp_heap_region_command(p->lease,p->operations->heap,CP_HEAP_RELEASE,p->nonce,0,0);
    if(status)return fail(p,status);
    p->phase=CP_CODE_RELEASED;return 0;
}
