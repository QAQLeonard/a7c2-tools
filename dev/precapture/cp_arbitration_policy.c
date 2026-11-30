/* Offline donor-matched request selection. No hook or hardware admission.
 * The caller must still deliver every real request-edge reference notice;
 * preserving request13 alone is not a complete capture-arbitration port. */
#include "cp_arbitration_policy.h"
u32 precapture_arbitration_preserve(u32 active,u32 candidate,u32 current) {
    if(active!=1u||candidate>=14u||current>=14u)return candidate;
    if((candidate==13u&&current)||(candidate&&current==13u))return current;
    return candidate;
}
int precapture_arbitration_edges(u32 old,const u8 *table,u32 bytes,struct precapture_request_plan *out) {
    if(!table||!out||bytes!=0xf4u||(old&~0x3fffu)||((__UINTPTR_TYPE__)table&3u))return -22;
    u32 mask=0;
    for(u32 i=0;i<14;i++){
        u32 enabled=table[0x14u+i*16u];
        if(enabled>1u)return -22;
        mask|=enabled<<i;
    }
    out->mask=mask;out->count=0;
    for(u32 i=0;i<14;i++)if((old^mask)&(1u<<i)){
        struct precapture_request_edge *edge=&out->edges[out->count++];
        edge->enabled=(mask>>i)&1u;edge->request=i;
        edge->context=*(const u32 *)(table+0x18u+i*16u);
        /* C2's original 3026 helper callers pass zero here. The donor has
         * an additional per-request field absent from the target layout. */
        edge->parameter=0;
    }
    return 1;
}
