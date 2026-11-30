#include "cp_arbitration_runtime.h"
int precapture_arbitration_step(struct precapture_arbitration_state *s,
    const struct precapture_arbitration_view *v,u32 *selected) {
    if(!s||!v||!selected||!v->owner||v->active>1u||v->candidate>=14u||v->current>=14u)return -22;
    if(s->fault)return -5;
    if((!s->owner&&!v->active)||(s->owner&&s->owner!=v->owner)){
        *selected=v->candidate;return 0;
    }
    if(!v->notice)return -22;
    u32 old=s->owner?s->mask:(v->current?1u<<v->current:0u);
    struct precapture_request_plan plan;
    int status=precapture_arbitration_edges(old,v->table,v->table_bytes,&plan);
    if(status!=1)return status;
    if(!v->active&&v->current!=13u&&!(plan.mask&(1u<<13))){
        /* The original C2 path knows only its current request reference.
         * Retire the extra donor-style references before handing it back.
         * Do not manufacture a missing current-reference start. */
        if(v->current&&!(old&(1u<<v->current)))return -117;
        for(u32 i=0;i<14;i++)if(i!=v->current&&(old&(1u<<i)))
            v->notice(v->notice_context,0,i,0,0);
        s->owner=0;s->mask=0;s->suppress=0;
        *selected=v->candidate;return 1;
    }
    for(u32 i=0;i<plan.count;i++){
        const struct precapture_request_edge *edge=&plan.edges[i];
        v->notice(v->notice_context,edge->enabled,edge->request,edge->context,edge->parameter);
    }
    s->owner=v->owner;s->mask=plan.mask;s->suppress=1;
    *selected=precapture_arbitration_preserve(1,v->candidate,v->current);
    return 1;
}
