/* Offline high-code loader prototype. No frame,button,queue or sensor hook.
 * The source slot is initialized file data used ONLY before native BSS clear.
 * The destination is a candidate gap whose ownership still needs live proof.
 */
typedef unsigned int u32;
typedef unsigned char u8;
typedef __UINTPTR_TYPE__ ptr;
#include "high_loader_inputs.private.h"
#include "high_module_format.h"

static u32 digest(const volatile u8 *p,u32 n) {
    u32 h=2166136261u;
    for(u32 i=0;i<n;i++)h=(h^p[i])*16777619u;
    return h;
}

void precapture_high_load(void) {
    volatile u32 *ready=(void*)(ptr)HIGH_READY;
    const volatile u32 *header=(void*)(ptr)0x108da0u;
    const volatile u32 *tables=(void*)(ptr)0x108f1cu;
    const volatile u32 *coarse=(void*)(ptr)0x108d98u;
    *ready=0;
    /* Exact ORIGINAL BSS,table placement and native layout. Never move these
     * bounds to make room. A mismatch returns without touching the gap.
     */
    if(header[0x148/4]!=0x10e2000u||header[0x14c/4]!=0x97bf5cu||
       header[0x150/4]!=0x120a000u||*tables!=0x1b88000u||*coarse!=0x1b8c000u)
        return;
    const volatile struct pc_high_image_header *m=(void*)(ptr)HIGH_SOURCE;
    if(m->magic!=PC_HIGH_IMAGE_MAGIC||m->version!=PC_HIGH_IMAGE_VERSION||
       m->header_bytes!=PC_HIGH_HEADER_BYTES||m->source_tag!=0x58389855u||
       m->runtime_ABI!=PC_HIGH_RUNTIME_ABI||m->code_bytes!=HIGH_BYTES||
       m->code_capacity!=PC_HIGH_CODE_CAPACITY||m->state_bytes!=PC_HIGH_STATE_CAPACITY||
       m->export_count!=PC_HIGH_EXPORTS||m->code_digest!=HIGH_DIGEST||
       m->export_digest!=HIGH_EXPORT_DIGEST||m->flags!=PC_HIGH_LOAD_ONLY_OFF)return;
    if(m->reserved[0]!=PC_HIGH_LIFETIME_BASE||m->reserved[1]!=PC_HIGH_LIFETIME_BYTES||
       m->reserved[2]!=1u||m->reserved[3]||HIGH_BYTES>PC_HIGH_LIFETIME_BASE-HIGH_BEGIN)return;
    if(m->padding[0]||m->padding[1])return;
    for(u32 i=0;i<PC_HIGH_EXPORTS;i++)
        if(m->exports[i].slot!=i+1u||!(m->exports[i].offset&1u)||
           (m->exports[i].offset&~1u)>=HIGH_BYTES)return;
    if(digest((const volatile u8*)m->exports,sizeof(m->exports))!=HIGH_EXPORT_DIGEST)return;
    const volatile u8 *source=(void*)(ptr)(HIGH_SOURCE+PC_HIGH_HEADER_BYTES);
    if(digest(source,HIGH_BYTES)!=HIGH_DIGEST)return;
    volatile u8 *target=(void*)(ptr)HIGH_BEGIN;
    for(u32 i=0;i<HIGH_BYTES;i++)target[i]=source[i];
    if(digest(target,HIGH_BYTES)!=HIGH_DIGEST)return;
    void (*map)(u32,u32,u32,u32)=(void*)(ptr)0x108768u;
    /* Native mapper bit0 selects read-only AP permissions. These pages
     * include the mutable owned ledger,so retain privileged write access. */
    map(HIGH_BEGIN,8192u,HIGH_BEGIN,14u);
    *ready=HIGH_DIGEST;
}

/* Read-only presence query. It never initializes the control runtime,arms an
 * observer or enters any high-code function. Only a matching boot publication
 * permits reading the bounded copied bytes for a new digest comparison.
 */
void precapture_high_status(volatile u8 *message) {
    const volatile u32 *ready=(void*)(ptr)HIGH_READY;
    u32 published=*ready,actual=0;
    if(published==HIGH_DIGEST||published==(HIGH_DIGEST^PC_HIGH_ADMISSION_MARKER))
        actual=digest((void*)(ptr)HIGH_BEGIN,HIGH_BYTES);
    if(message[0]!=0xe2u) {
        /* Only after exact publication+digest qualification,execute the
         * existing pure immutable resolver. This separately tests executable
         * reachability and runtime initialization;it never arms or writes.
         */
        void (*probe)(volatile u8 *,volatile u32 *,u32)=(void *)(ptr)HIGH_PROBE;
        if(actual==HIGH_DIGEST)probe(message,(void *)(ptr)HIGH_READY,HIGH_DIGEST);
        else {
            volatile u32 *words=(void *)(message+8);message[1]=message[0]==0xe3u?0x67:0x68;
            words[0]=0;words[1]=0;words[2]=0;
        }
        return;
    }
    volatile u32 *words=(void*)(message+8);
    message[1]=0x66;
    words[0]=actual==HIGH_DIGEST?1u:0u;
    words[1]=HIGH_BYTES;words[2]=actual;
}

/* Only the original BSS-to-first-table gap cleanup is intercepted. The native
 * manager owns the mappings;all other unmaps and every failed load retain
 * their original behavior. No borrowed heap/page-table space is used.
 */
int precapture_high_unmap(const volatile u32 *manager,u32 address,u32 bytes,
                         u32 flags,int selector) {
    int (*original)(const volatile u32 *,u32,u32,u32,int)=(void*)(ptr)0x61a1f4u;
    volatile u32 *ready=(void*)(ptr)HIGH_READY;
    if(manager&&address==HIGH_BEGIN&&bytes==8192u&&!flags&&selector==-1&&
       manager[0]==0x1b88000u&&manager[1]==0x1b8c000u&&manager[2]==32u&&
       manager[0x20c/4]==0x1b88000u&&manager[0x210/4]==0x1b8c000u&&
       (*ready==HIGH_DIGEST||*ready==(HIGH_DIGEST^PC_HIGH_ADMISSION_MARKER))&&
       digest((void*)(ptr)HIGH_BEGIN,HIGH_BYTES)==HIGH_DIGEST)
        return 0;
    if(address==HIGH_BEGIN&&bytes==8192u&&!flags&&selector==-1)
        *ready=0; /* Never advertise bytes about to lose their mapping. */
    return original(manager,address,bytes,flags,selector);
}
