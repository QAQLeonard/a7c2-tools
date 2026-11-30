/* Serialized native owner only. Feature code/state stay retained until boot;
 * synchronous return is not permission to unload callbacks held by peers. */
#ifndef CAMERA_CP_FEATURE_LOADER_H
#define CAMERA_CP_FEATURE_LOADER_H
#include "cp_code_publication.h"
enum cp_feature_phase {CP_FEATURE_EMPTY,CP_FEATURE_ALLOCATING,CP_FEATURE_UPLOADING,
    CP_FEATURE_INITIALIZING,CP_FEATURE_READY,CP_FEATURE_FAULT};
struct cp_feature_slot {
    hr_u32 owner,nonce,phase,init_offset,request_offset,state_bytes;
    int error;
    struct cp_heap_region code_region,state_region;
    struct cp_code_publication publication;
};
struct cp_feature_loader {
    struct cp_feature_slot *slots;
    hr_u32 capacity;
    const struct cp_code_operations *operations;
};
/* Request32 bytes,reply64 bytes inherited from platform. Operations32..36:
 * begin(owner,nonce,codebytes,statebytes), upload(owner,offset,data0,data1),
 * commit(owner,nonce,initoffset,requestoffset), query(owner,nonce),
 * invoke(owner,nonce,featureop,arg). Upload replies include actual readback.
 * No raw-memory peek/poke, firmware writer, event hook or unload operation. */
int cp_feature_loader_request(struct cp_feature_loader *,const hr_u32 *,hr_u32 *);
#endif
