/* Target CP data-resource RPC core. Native code-publication functions are
 * supplied as separate exports, never implicitly run during initialization. */
#include "cp_heap_registry.h"
#include "cp_feature_loader.h"
#ifdef CP_RUNTIME_NATIVE_HOOKS
#include "cp_native_hook_directory.h"
#endif
typedef __UINTPTR_TYPE__ P;
#define CORE_MAGIC 0x31545243u
struct core_state {
    hr_u32 magic;
    struct cp_heap_operations heap;
    struct cp_heap_registry registry;
    struct cp_heap_slot slots[16];
    struct cp_code_operations code_operations;
    struct cp_feature_loader features;
    struct cp_feature_slot feature_slots[4];
#ifdef CP_RUNTIME_NATIVE_HOOKS
    struct cp_native_hook_directory hooks;
#endif
};
extern __attribute__((visibility("hidden"))) int cp_native_code_mapping(hr_u32,struct cp_code_mapping*);
extern __attribute__((visibility("hidden"))) void cp_native_code_clean(hr_u32,hr_u32);
extern __attribute__((visibility("hidden"))) int cp_native_code_protect(hr_u32,hr_u32,hr_u32);
extern __attribute__((visibility("hidden"))) int cp_native_code_tlb(hr_u32,hr_u32,hr_u32);
extern __attribute__((visibility("hidden"))) int cp_native_code_instructions(hr_u32,hr_u32,hr_u32);
_Static_assert(sizeof(struct core_state)<=4096,"Bootstrap data allocation contract");
int cp_runtime_initialize(void*storage){
    struct core_state*r=storage;
    volatile hr_u32 *words=storage;
    for(hr_u32 i=0;i<sizeof(*r)/4;i++)words[i]=0;
    r->heap.allocate=(void*)(P)0x618aecu;r->heap.release=(void*)(P)0x618b8cu;r->heap.root=(void*)(P)0x1a9ddb0u;
    int status=cp_heap_registry_init(&r->registry,r->slots,16,&r->heap);
    r->code_operations.heap=&r->heap;
    r->code_operations.mapping=cp_native_code_mapping;r->code_operations.clean=cp_native_code_clean;
    r->code_operations.protect=cp_native_code_protect;r->code_operations.tlb=cp_native_code_tlb;
    r->code_operations.instructions=cp_native_code_instructions;
    r->features=(struct cp_feature_loader){r->feature_slots,4,&r->code_operations};
    if(!status){
#ifdef CP_RUNTIME_NATIVE_HOOKS
        cp_native_hook_initialize(&r->hooks);
        /* Root stays absent until slot0's typed controller is admitted.
         * Native queue callbacks can then rely on its state being bound. */
#endif
        r->magic=CORE_MAGIC;
    }return status;
}
int cp_runtime_request(void*storage,const hr_u32*m,hr_u32*out){
    struct core_state*r=storage;if(r->magic!=CORE_MAGIC)return -19;
#ifdef CP_RUNTIME_NATIVE_HOOKS
    if(m[3]==37u){
        int status=cp_native_hook_bind(&r->hooks,&r->features,m[4],m[5],m[6],m[7]);
        if(!status&&!m[6])
            __atomic_store_n((hr_u32*)(P)CP_NATIVE_HOOK_ROOT,(hr_u32)(P)&r->hooks,__ATOMIC_RELEASE);
        if(!status&&(m[6]==2u||m[6]==3u)){
            hr_u32 address=m[6]==3u?CP_NATIVE_RELEASE_ENTRY:CP_NATIVE_ARBITRATION_ENTRY;
            __atomic_store_n((hr_u32*)(P)address,r->hooks.addresses[m[6]],__ATOMIC_RELEASE);
        }
        out[6]=(hr_u32)(P)&r->hooks;out[7]=r->hooks.abi;out[8]=r->hooks.bytes;
        if(m[6]<CP_NATIVE_HOOK_SLOTS)out[9]=r->hooks.addresses[m[6]];
        return status;
    }
#endif
    if(m[3]==22u){out[6]=2;out[7]=sizeof(*r);out[8]=r->registry.capacity;
        out[9]=r->features.capacity;return 0;}
    if(m[3]>=32u){
        if(m[3]==34u){hr_u32 dacr;__asm__ volatile("mrc p15,0,%0,c3,c0,0":"=r"(dacr));
            if(dacr!=0x55555555u)return -95;}
        return cp_feature_loader_request(&r->features,m,out);
    }
    struct cp_heap_token t;int status;
    if(m[3]==16u){
        struct cp_heap_request q={m[4],m[5],m[6],m[7],4096};
        status=cp_heap_registry_reserve(&r->registry,&q,&t);
        if(status)return status;
    }else{
        t.index=m[4];t.generation=m[5];t.owner=m[6];t.nonce=m[7];
        if(m[3]==17u)status=cp_heap_registry_retain(&r->registry,&t);
        else if(m[3]==18u)status=cp_heap_registry_put(&r->registry,&t);
        else if(m[3]==19u)status=cp_heap_registry_drain(&r->registry,&t);
        else if(m[3]==20u)status=cp_heap_registry_release(&r->registry,&t);
        else if(m[3]==21u)status=cp_heap_registry_get(&r->registry,&t)?0:-116;
        else return -22;
        if(status)return status;
    }
    out[6]=t.index;out[7]=t.generation;out[8]=t.owner;out[9]=t.nonce;
    const struct cp_heap_slot*s=cp_heap_registry_get(&r->registry,&t);
    out[10]=s?s->region.base:0;out[11]=s?s->region.bytes:0;out[12]=s?s->references:0;
    out[13]=s?s->draining:1;out[14]=s?s->region.phase:CP_HEAP_RELEASED;
    out[15]=r->registry.slots[t.index].region.free_calls;
    return 0;
}
