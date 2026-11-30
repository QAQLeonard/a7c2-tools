#include "cp_native_hook_directory.h"
#include "cp_native_control_abi.h"
void cp_native_hook_initialize(struct cp_native_hook_directory *d){
    d->abi=CP_NATIVE_HOOK_ABI;d->bytes=sizeof(*d);
    for(hr_u32 i=0;i<CP_NATIVE_HOOK_SLOTS;i++)d->addresses[i]=d->owners[i]=d->nonces[i]=0;
}
int cp_native_hook_bind(struct cp_native_hook_directory *d,const struct cp_feature_loader *l,
    hr_u32 owner,hr_u32 nonce,hr_u32 index,hr_u32 offset){
    if(index>=CP_NATIVE_HOOK_SLOTS||(offset&3u))return -22;
    if(!index&&offset)return -22;
    const struct cp_feature_slot *s=0;
    for(hr_u32 i=0;i<l->capacity;i++)if(l->slots[i].owner==owner&&l->slots[i].nonce==nonce){s=l->slots+i;break;}
    if(!s||s->phase!=CP_FEATURE_READY)return -19;
    if(!index){
        if(s->state_bytes<CP_NATIVE_CONTROL_RUNTIME_BYTES+sizeof(struct cp_native_control_callbacks)||s->publication.payload_bytes<4u)return -95;
        const struct cp_native_control_callbacks *v=(const void*)(__UINTPTR_TYPE__)
            (s->state_region.base+CP_NATIVE_CONTROL_RUNTIME_BYTES);
        if(v->abi!=CP_NATIVE_CONTROL_CALLBACK_ABI)return -95;
        const hr_u32 *entries=&v->frame_parameter;
        for(hr_u32 i=0;i<4;i++)if((entries[i]&3u)||entries[i]<s->code_region.base||
            entries[i]-s->code_region.base>s->publication.payload_bytes-4u)return -95;
    }
    hr_u32 bytes=index?s->publication.payload_bytes:s->state_bytes;
    if(bytes<4u||offset>bytes-4u)return -22;
    hr_u32 target=(index?s->code_region.base:s->state_region.base)+offset;
    hr_u32 current=__atomic_load_n(d->addresses+index,__ATOMIC_ACQUIRE);
    if(current)return current==target&&d->owners[index]==owner&&d->nonces[index]==nonce?0:-16;
    d->owners[index]=owner;d->nonces[index]=nonce;
    __atomic_store_n(d->addresses+index,target,__ATOMIC_RELEASE);
    return 0;
}
