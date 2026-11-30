/* Native CP heap ownership. No pixel allocator, mapping or execution API. */
#ifndef CAMERA_CP_HEAP_REGION_H
#define CAMERA_CP_HEAP_REGION_H
typedef unsigned int hr_u32;
enum cp_heap_phase {CP_HEAP_EMPTY,CP_HEAP_ALLOCATING,CP_HEAP_HELD,
    CP_HEAP_RELEASING,CP_HEAP_RELEASED,CP_HEAP_FAILED,CP_HEAP_UNCERTAIN};
enum cp_heap_operation {CP_HEAP_QUERY,CP_HEAP_RESERVE,CP_HEAP_RELEASE};
#define CP_HEAP_MAGIC 0x31524843u
struct cp_heap_region {
    hr_u32 magic,abi,phase,nonce,generation;int error;
    hr_u32 raw,base,bytes,allocation_bytes,alignment,alloc_calls,free_calls,stamp,heap_root,published;
    hr_u32 reserved[8];
};
_Static_assert(sizeof(struct cp_heap_region)==96,"CP heap lease state");
struct cp_heap_operations {
    void *(*allocate)(hr_u32);
    void (*release)(void *);
    const volatile hr_u32 *root;
};
/* Run in a task that may use the original mutex-protected heap. Reserve is
 * single-attempt; query never allocates. Unknown/published/corrupt storage
 * is retained. This is a data allocation, never proof of code executability.
 * The returned payload consists of complete alignment-sized units; guards
 * and allocator bookkeeping remain outside those units. */
int cp_heap_region_command(struct cp_heap_region *,const struct cp_heap_operations *,
    hr_u32 operation,hr_u32 nonce,hr_u32 bytes,hr_u32 alignment);
#endif
