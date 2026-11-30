/* Original S1 handler registration, observation only. All state is supplied
 * by the feature loader. Never starts a capture or changes frame ownership. */
#include "s1_native_profile.h"
typedef unsigned int U;
typedef __UINTPTR_TYPE__ P;
struct observer;
struct proxy {U*vtable;struct observer*state;U*original;U kind;};
struct event {U serial,kind,command,first,second,origin,bytes;int result;U returned;};
struct observer {U abi,phase,mask,count,forwarded,fault;U vtable[3];
    struct proxy proxies[2];struct event rows[64];};
_Static_assert(sizeof(struct observer)<=4096,"Independent feature state extent");
static int equal(const volatile U*a,const U*b,U count){for(U i=0;i<count;i++)if(a[i]!=b[i])return 0;return 1;}
static int observed(struct proxy*p,const U*message){
    struct observer*s=p->state;struct event*row=0;
    if(s->phase==2u&&!s->fault){
        U(*length)(const void*)=(void*)(P)S1_LENGTH;
        U(*origin)(const void*)=(void*)(P)S1_ORIGIN;
        U bytes=length(message-1);
        if(bytes>=8u&&bytes<=4096u&&s->count<64u){
            row=s->rows+s->count++;row->serial=s->count;row->kind=p->kind;
            row->bytes=bytes;row->command=message[0];row->origin=origin(message-1);
            row->first=bytes>=12u?message[1]:0;row->second=bytes>=16u?message[2]:0;
        }else s->fault=bytes>=8u&&bytes<=4096u?28u:22u;
    }
    int(*original)(void*,const U*)=(void*)(P)*(const U*)(P)p->original[0];
    int result=original(p->original,message);s->forwarded++;
    if(row){row->result=result;row->returned=1;}
    return result;
}
static void original_destructor(struct proxy*p,U index){
    void(*original)(void*)=(void*)(P)((const U*)(P)p->original[0])[index];original(p->original);
}
static void destructor(struct proxy*p){original_destructor(p,1);}
static void deleting_destructor(struct proxy*p){original_destructor(p,2);}
__attribute__((visibility("default"))) int cp_s1_initialize(void*storage){
    struct observer*s=storage;
    s->vtable[0]=(U)(P)observed;s->vtable[1]=(U)(P)destructor;s->vtable[2]=(U)(P)deleting_destructor;
    for(U i=0;i<2;i++){s->proxies[i].vtable=s->vtable;s->proxies[i].state=s;s->proxies[i].kind=i;}
    s->abi=1;s->phase=1;return 0;
}
__attribute__((visibility("default"))) int cp_s1_request(void*storage,const U*m,U*out){
    struct observer*s=storage;U operation=m[6];
    volatile U*root=(void*)(P)S1_ROOT;
    const U objects[2]={S1_OBJECT0,S1_OBJECT1},tables[2]={S1_VTABLE0,S1_VTABLE1};
    void(*bind)(void*,U,const void*)=(void*)(P)S1_REGISTER;
    if(s->abi!=1)return -19;
    if(operation==1){
        if(s->phase!=1)return -16;
        if(!equal((const void*)(P)(S1_REGISTER&~1u),register_prefix,sizeof(register_prefix)/4)||
           !equal((const void*)(P)S1_DISPATCH,dispatch_prefix,sizeof(dispatch_prefix)/4))return -116;
        for(U i=0;i<2;i++){
            const U*table=(const void*)(P)tables[i];
            U method=i?S1_METHOD1:S1_METHOD0,destruct=i?S1_DESTRUCTOR1:S1_DESTRUCTOR0;
            U deleting=i?S1_DELETING1:S1_DELETING0;
            if(root[i+1]!=objects[i]||*(const U*)(P)objects[i]!=tables[i]||
                table[0]!=method||table[1]!=destruct||table[2]!=deleting)return -116;
            s->proxies[i].original=(void*)(P)objects[i];
        }
        /* Called through the already-qualified serialized S1 ingress. The
         * original registration writes one aligned object word per class. */
        s->phase=2;
        for(U i=0;i<2;i++){
            bind((void*)root,i,s->proxies+i);s->mask|=1u<<i;
            if(root[i+1]!=(U)(P)(s->proxies+i)){s->phase=4;s->fault=116;return -116;}
        }
    }else if(operation==2){
        if(s->phase!=2&&s->phase!=4)return -16;
        for(U i=0;i<2;i++)if((s->mask>>i)&1u){
            if(root[i+1]!=(U)(P)(s->proxies+i)){s->phase=4;s->fault=116;return -116;}
            bind((void*)root,i,s->proxies[i].original);s->mask&=~(1u<<i);
        }
        s->phase=3;
    }else if(operation==4){
        if(m[7]>=s->count)return -2;const struct event*r=s->rows+m[7];
        out[6]=r->serial;out[7]=r->kind;out[8]=r->command;out[9]=r->first;out[10]=r->second;
        out[11]=r->origin;out[12]=r->bytes;out[13]=(U)r->result;out[14]=r->returned;out[15]=0;return 0;
    }else if(operation!=3)return -22;
    out[6]=s->abi;out[7]=s->phase;out[8]=s->count;out[9]=s->mask;
    out[10]=s->fault;out[11]=s->forwarded;out[12]=sizeof(*s);return 0;
}
