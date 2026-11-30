#include "cp_heap_registry.h"
int cp_heap_registry_init(struct cp_heap_registry *r,struct cp_heap_slot *slots,
    hr_u32 capacity,const struct cp_heap_operations *ops){
    if(!r||!slots||!capacity||!ops||!ops->root||!ops->allocate||!ops->release)return -22;
    if(r->slots)return -16;
    r->slots=slots;r->capacity=capacity;r->operations=ops;return 0;
}
const struct cp_heap_slot *cp_heap_registry_get(const struct cp_heap_registry *r,const struct cp_heap_token *t){
    if(!r||!t||t->index>=r->capacity)return 0;
    const struct cp_heap_slot *s=r->slots+t->index;
    return s->owner&&s->owner==t->owner&&s->region.nonce==t->nonce&&
        s->region.generation==t->generation?s:0;
}
int cp_heap_registry_reserve(struct cp_heap_registry *r,const struct cp_heap_request *q,struct cp_heap_token *t){
    if(!r||!r->slots||!q||!t||!q->owner||!q->nonce)return -22;
    if(q->kind!=CP_HEAP_STATE&&q->kind!=CP_HEAP_TRACE)return -95;
    hr_u32 candidate=r->capacity;
    for(hr_u32 i=0;i<r->capacity;i++){
        struct cp_heap_slot *s=r->slots+i;
        if(s->owner==q->owner&&s->region.nonce==q->nonce)return -114;
        if(candidate==r->capacity&&!s->owner&&
           (!s->region.magic||s->region.phase==CP_HEAP_RELEASED))candidate=i;
    }
    if(candidate==r->capacity)return -28;
    struct cp_heap_slot *s=r->slots+candidate;
    s->owner=q->owner;s->kind=q->kind;s->references=0;s->draining=0;
    int status=cp_heap_region_command(&s->region,r->operations,CP_HEAP_RESERVE,q->nonce,q->bytes,q->alignment);
    if(status&&s->region.phase!=CP_HEAP_UNCERTAIN){
        if(s->region.phase==CP_HEAP_FAILED&&!s->region.raw)
            cp_heap_region_command(&s->region,r->operations,CP_HEAP_RELEASE,q->nonce,0,0);
        s->owner=0;s->kind=0;return status;
    }
    t->index=candidate;t->generation=s->region.generation;t->owner=q->owner;t->nonce=q->nonce;
    return status;
}
int cp_heap_registry_retain(struct cp_heap_registry *r,const struct cp_heap_token *t){
    struct cp_heap_slot *s=(void*)cp_heap_registry_get(r,t);
    if(!s)return -116;
    if(s->draining||s->region.phase!=CP_HEAP_HELD)return -16;
    if(s->references==0xffffffffu)return -75;
    s->references++;s->region.published=1;return 0;
}
int cp_heap_registry_put(struct cp_heap_registry *r,const struct cp_heap_token *t){
    struct cp_heap_slot *s=(void*)cp_heap_registry_get(r,t);
    if(!s)return -116;
    if(!s->references)return -22;
    s->references--;s->region.published=s->references!=0;return 0;
}
int cp_heap_registry_drain(struct cp_heap_registry *r,const struct cp_heap_token *t){
    struct cp_heap_slot *s=(void*)cp_heap_registry_get(r,t);
    if(!s)return -116;
    s->draining=1;return 0;
}
int cp_heap_registry_release(struct cp_heap_registry *r,const struct cp_heap_token *t){
    struct cp_heap_slot *s=(void*)cp_heap_registry_get(r,t);
    if(!s)return -116;
    if(!s->draining||s->references)return -16;
    int status=cp_heap_region_command(&s->region,r->operations,CP_HEAP_RELEASE,t->nonce,0,0);
    if(!status){s->owner=0;s->kind=0;}
    return status;
}
