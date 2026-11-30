/* Shared CP data leases. Call only from one serialized owner task;
 * callbacks post reference/drain events to that task. No image/code API. */
#ifndef CAMERA_CP_HEAP_REGISTRY_H
#define CAMERA_CP_HEAP_REGISTRY_H
#include "cp_heap_region.h"
enum cp_heap_kind {CP_HEAP_STATE=1,CP_HEAP_TRACE=2};
struct cp_heap_token {hr_u32 index,generation,owner,nonce;};
struct cp_heap_request {hr_u32 owner,nonce,kind,bytes,alignment;};
struct cp_heap_slot {
    struct cp_heap_region region;
    hr_u32 owner,kind,references,draining;
};
struct cp_heap_registry {
    struct cp_heap_slot *slots;
    hr_u32 capacity;
    const struct cp_heap_operations *operations;
};
_Static_assert(sizeof(struct cp_heap_registry)==12,"CP registry ABI");
_Static_assert(sizeof(struct cp_heap_slot)==112,"CP slot ABI");
_Static_assert(sizeof(struct cp_heap_token)==16,"CP token ABI");
/* Registry and slots must be fresh zeroed caller-owned storage, never the
 * 8KiB legacy arena. Capacity is caller-supplied; no fixed feature count. */
int cp_heap_registry_init(struct cp_heap_registry *,struct cp_heap_slot *,hr_u32,
    const struct cp_heap_operations *);
/* Every reservation uses native malloc, not a slice of another feature's
 * lease. Owner+nonce identifies an active lease. NULL/OOM consumes no live slot;
 * uncertain allocations retain their slot/token and must not be retried. */
int cp_heap_registry_reserve(struct cp_heap_registry *,const struct cp_heap_request *,struct cp_heap_token *);
const struct cp_heap_slot *cp_heap_registry_get(const struct cp_heap_registry *,const struct cp_heap_token *);
int cp_heap_registry_retain(struct cp_heap_registry *,const struct cp_heap_token *);
int cp_heap_registry_put(struct cp_heap_registry *,const struct cp_heap_token *);
int cp_heap_registry_drain(struct cp_heap_registry *,const struct cp_heap_token *);
/* Drain is explicit. Free waits for all published/in-flight references. */
int cp_heap_registry_release(struct cp_heap_registry *,const struct cp_heap_token *);
#endif
