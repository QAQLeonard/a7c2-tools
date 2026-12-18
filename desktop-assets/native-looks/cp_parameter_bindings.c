#include "cp_parameter_bindings.h"
typedef __UINTPTR_TYPE__ P;
struct pc_parameter_header {
    struct pc_parameter_header *next;
    struct pc_parameter_bindings *owner;
    void *header;
    u32 enabled,auxiliary_valid,auxiliary,cap_free,raw_free,allocated_count,display_pending,original[4];
    u32 look_id;
};
static u32 enter(struct pc_parameter_bindings *s){
    return s->sync.enter();
}
static void leave(struct pc_parameter_bindings *s,u32 token){
    s->sync.leave(token);
}
void pc_parameter_capture(struct pc_parameter_bindings *s,u32 id,u32 enabled){
    u32 token=enter(s);s->cache_id=id;s->cache_enabled=enabled;s->cache_valid=1;leave(s,token);
}
u32 pc_parameter_snapshot(struct pc_parameter_bindings *s,u32 id){
    u32 token=enter(s);u32 enabled=s->cache_valid&&s->cache_id==id?s->cache_enabled:0u;leave(s,token);
    return enabled;
}
u32 pc_parameter_header_enabled(struct pc_parameter_bindings *s,const void *header){
    u32 token=enter(s);u32 enabled=0;
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==header){enabled=n->enabled;break;}
    leave(s,token);return enabled;
}
/* Exact native 473e54..473e7a delegate ABI: receiver is Frame+8 plus
 * the signed member adjustment; Frame is the second argument. */
static u32 final_parameter_header(void *delegate,void *frame){
    u32 *words=delegate;
    struct pc_parameter_header *n=(void*)(P)words[2];
    struct pc_parameter_bindings *s=n->owner;
    u32 original[4];for(u32 i=0;i<4;i++)original[i]=n->original[i];
    for(u32 i=0;i<4;i++)words[i]=original[i];
    u32 token=enter(s);
    struct pc_parameter_header **link=&s->first;
    while(*link!=n)link=&(*link)->next;
    *link=n->next;s->headers--;leave(s,token);
    s->memory.release(n);
    if(original[2]||(original[3]&1u)){
        P receiver=(P)delegate+((int)original[1]>>1),method=original[0];
        if(original[1]&1u)method=*(const u32*)(P)(*(const u32*)receiver+method);
        u32(*call)(void*,void*)=(void*)method;
        return call((void*)receiver,frame);
    }
    return 0;
}
__attribute__((noinline)) static int bind_object(struct pc_parameter_bindings *s,void *frame,u32 value,u32 auxiliary){
    void *header=(void*)((u8*)frame+0x20);
    u32 token=enter(s);
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==header){
            if(auxiliary==1u){n->auxiliary=value;n->auxiliary_valid=1;}
            else if(!auxiliary)n->enabled=value;
            else if(auxiliary==3u)n->look_id=value;
            leave(s,token);return 0;
        }
    leave(s,token);
    if((!auxiliary||auxiliary==3u)&&!value)return 0;
    struct pc_parameter_header *n=s->memory.allocate(sizeof(*n));
    if(!n)return -12;
    n->owner=s;n->header=header;n->enabled=auxiliary?0:value;
    n->auxiliary_valid=auxiliary==1u;n->auxiliary=auxiliary==1u?value:0;
    n->display_pending=0;
    n->look_id=auxiliary==3u?value:0;
    n->cap_free=n->raw_free=0xffffffffu;
    n->allocated_count=0xffffu;
    u32 *delegate=(void*)((u8*)frame+8);
    for(u32 i=0;i<4;i++)n->original[i]=delegate[i];
    token=enter(s);n->next=s->first;s->first=n;s->headers++;
    /* Constructor-owned Frame: delegate is not concurrently published.
     * Restore all sixteen bytes before invoking its original final callback. */
    delegate[0]=(u32)(P)final_parameter_header;delegate[1]=0;
    delegate[2]=(u32)(P)n;delegate[3]=0;
    leave(s,token);return 0;
}
int pc_parameter_bind_header(struct pc_parameter_bindings *s,void *frame,u32 enabled){
    return bind_object(s,frame,enabled,0);
}
int pc_parameter_bind_look_id(struct pc_parameter_bindings *s,void *frame,const u8 *id){
    u32 value=(u32)id[0]|(u32)id[1]<<8|(u32)id[2]<<16|(u32)id[3]<<24;
    return bind_object(s,frame,value,3);
}
int pc_parameter_read_look_id(struct pc_parameter_bindings *s,const void *frame,u8 *out){
    const void *key=(const u8*)frame+0x20;
    u32 token=enter(s),value=0;
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==key){value=n->look_id;break;}
    leave(s,token);
    for(u32 i=0;i<4;i++)out[i]=(u8)(value>>(i*8));
    return value!=0;
}
int pc_parameter_bind_auxiliary(struct pc_parameter_bindings *s,void *parent,u32 value){
    return bind_object(s,parent,value,1);
}
int pc_parameter_bind_display(struct pc_parameter_bindings *s,void *parent){
    return bind_object(s,parent,0,2);
}
u32 pc_parameter_display_pending(struct pc_parameter_bindings *s,const void *parent){
    const void *key=(const u8*)parent+0x20;
    u32 token=enter(s),pending=0;
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==key){pending=n->display_pending;break;}
    leave(s,token);return pending;
}
void pc_parameter_display_store(struct pc_parameter_bindings *s,const void *parent,u32 value){
    const void *key=(const u8*)parent+0x20;
    u32 token=enter(s);
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==key){n->display_pending=value;break;}
    leave(s,token);
}
int pc_parameter_read_auxiliary(struct pc_parameter_bindings *s,const void *parent,u32 *value){
    const void *key=(const u8*)parent+0x20;
    u32 token=enter(s),found=0;
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==key){
            found=n->auxiliary_valid;
            if(found)*value=n->auxiliary;
            break;
        }
    leave(s,token);return (int)found;
}
void pc_parameter_store_pressure(struct pc_parameter_bindings *s,const void *frame,u32 which,u32 value){
    const void *key=(const u8*)frame+0x20;
    u32 token=enter(s);
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==key){
            if(which==0u)n->cap_free=value;
            else n->raw_free=value;
            break;
        }
    leave(s,token);
}
void pc_parameter_read_pressure(struct pc_parameter_bindings *s,const void *frame,u32 *values){
    const void *key=(const u8*)frame+0x20;
    u32 token=enter(s);values[0]=values[1]=0xffffffffu;
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==key){values[0]=n->cap_free;values[1]=n->raw_free;break;}
    leave(s,token);
}
void pc_parameter_prepared_count_store(struct pc_parameter_bindings *s,u32 index,u32 count){
    /* Bound comes from C2's original 16-entry/48-byte native table. */
    if(index>=16u)return;
    u32 token=enter(s);s->prepared_count[index]=(unsigned short)count;leave(s,token);
}
u32 pc_parameter_prepared_count_take(struct pc_parameter_bindings *s,u32 index){
    if(index>=16u)return 0xffffu;
    u32 token=enter(s),value=s->prepared_count[index];
    s->prepared_count[index]=0xffffu;leave(s,token);return value;
}
void pc_parameter_store_allocated_count(struct pc_parameter_bindings *s,const void *frame,u32 value){
    const void *key=(const u8*)frame+0x20;
    u32 token=enter(s);
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==key){n->allocated_count=value;break;}
    leave(s,token);
}
u32 pc_parameter_allocated_count(struct pc_parameter_bindings *s,const void *frame){
    const void *key=(const u8*)frame+0x20;
    u32 token=enter(s),value=0xffffu;
    for(struct pc_parameter_header *n=s->first;n;n=n->next)
        if(n->header==key){value=n->allocated_count;break;}
    leave(s,token);return value;
}
