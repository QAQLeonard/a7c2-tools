/* Loadable controller composition. Native queue, S1 and frame bridges reuse
 * the established backend; no image allocator or private capture engine.
 * Entry publication is a separate platform operation, not module init. */
#include "cp_runtime.h"
#include "cp_arbitration_runtime.h"
#include "cp_precapture_native_bridge.h"
#include "cp_native_hook_directory.h"
#include "cp_native_control_abi.h"
#include "cp_parameter_bindings.h"
#include "cp_native_mr_runtime.h"
#include "precapture_gateway_profile.h"
#include "cp_flight_recorder.h"
#include "cp_flight_bulk.h"
#ifdef PRECAPTURE_FIXED_RESIDENT
#include "cp_lifetime_trace.h"
#endif
#if PRECAPTURE_FLIGHT_RECORDER
#include "frame_watch_profile.h"
#include "raw_watch_profile.h"
#endif
typedef __UINTPTR_TYPE__ P;
extern __attribute__((visibility("hidden"))) void cp_precapture_reference_native(void);
extern __attribute__((visibility("hidden"))) void cp_precapture_frame_parameter_native(void);
extern __attribute__((visibility("hidden"))) void cp_precapture_parameter_dispatch_native(void);
extern __attribute__((visibility("hidden"))) void cp_precapture_release_native(void);
extern __attribute__((visibility("hidden"))) void cp_precapture_arbitration_native(void);
#define REQUIRED_BRIDGES 127u
struct precapture_feature {
    struct precapture_runtime runtime;
    struct cp_native_control_callbacks callbacks;
    struct pc_parameter_bindings parameters;
    struct precapture_arbitration_state arbitration;
    struct pc_native_bridge native;
    u32 abi,bridges;
    u32 completed_context,completed_status,completed_origin,completed_count;
    struct pc_native_mr_runtime mr;
#ifdef PRECAPTURE_FIXED_RESIDENT
    struct pc_cp_lifetime lifetime;
#endif
#if PRECAPTURE_FLIGHT_RECORDER
    /* First512 events are immutable after publication. Full stops logging,
     * never capture. Separate writers reserve separate rows; no ring reuse. */
    u32 flight_armed,flight_reserved;
    u32 flight_last_selection[4],flight_last_qcount;
    u32 flight_cancel_seen,flight_cancel_mask;
    u32 flight_capture_started,flight_parameter_seen,flight_parameter[4];
    u32 flight_frame_lock,flight_frame_skipped,flight_frames_attached,flight_unknown_seen;
    u32 flight_wrappers[10];
    u32 flight_frame[2][7];
    u32 flight_frame_inputs[2][2],flight_class_mask;
    u32 flight_frame_details[2][6],flight_frame_callbacks;
    u32 flight_class_inputs[2][8],flight_stage_calls[8],flight_first_drop_bound;
    u32 flight_owner,flight_nonce;
    u32 flight_raw_wrappers[8],flight_binding_mask,flight_service_node;
    u32 flight_frame_vtable[6],flight_drop[6];
    u32 flight_raw_keys[8],flight_raw_calls,flight_end_markers;
    u32 flight_resource[18];
    u32 flight_frames[PC_FLIGHT_FRAME_CAPACITY][16],flight_frames_count,flight_frames_overflow;
    u32 flight[PC_FLIGHT_EVENT_CAPACITY][10];
    u32 flight_bulk_reply[PC_FLIGHT_BULK_BYTES/4u];
#endif
};
_Static_assert(sizeof(struct precapture_feature)<=PC_FLIGHT_STATE_BYTES,"Independent feature state");
_Static_assert(__builtin_offsetof(struct precapture_feature,callbacks)==CP_NATIVE_CONTROL_RUNTIME_BYTES,"Native callback prefix");
__attribute__((section(".rodata.pc_state"),used))
static const volatile u32 precapture_feature_state_word=0;
struct precapture_runtime *precapture_feature_runtime(void){
    return (void*)(P)precapture_feature_state_word;
}
static struct precapture_feature *feature(void){
    return (void*)precapture_feature_runtime();
}
#ifdef PRECAPTURE_FIXED_RESIDENT
struct pc_cp_lifetime *precapture_feature_lifetime(void){return &feature()->lifetime;}
#endif
struct pc_parameter_bindings *precapture_feature_parameters(void){return &feature()->parameters;}
struct pc_native_mr_runtime *precapture_feature_mr(void){return &feature()->mr;}
/* Offline composition entry points. Native call windows must be qualified
 * separately before these may replace C2 production calls. */
__attribute__((visibility("default")))
void cp_precapture_mr_reply(const u8 *reply,u32 bytes,u32 origin,const u8 *request){
    pc_native_mr_request_reply(reply,bytes,origin,request);
}
__attribute__((visibility("default")))
void cp_precapture_mr_clear(u32 reason){pc_native_mr_mode_clear(reason);}
__attribute__((visibility("default")))
int cp_precapture_mr_parameter_wait(void){return pc_native_mr_parameter_wait(&feature()->mr.parameters);}
__attribute__((visibility("default")))
void cp_precapture_mr_parameter_applied(u32 enabled){pc_native_mr_parameter_applied(&feature()->mr,enabled);}
__attribute__((visibility("default")))
void cp_precapture_mr_parameter_latch(const u8 *owner){pc_native_mr_parameter_latch(&feature()->mr.parameters,owner);}
__attribute__((visibility("default")))
int cp_precapture_mr_publish(u32 kind,const u8 *owner,u32 image,u32 result){
    struct pc_mr_parameter_state *p=&feature()->mr.parameters;
    u8 *flag=pc_mr_native_image_flag(&p->published,kind,image);
    if(!flag)return -22;
    if(kind==PC_MR_CONTROL_IMAGE)pc_native_mr_publish_first(&p->wait,flag,owner,result);
    else pc_native_mr_publish_second(&p->wait,flag,owner);
    return 0;
}

__attribute__((visibility("default")))
int cp_precapture_mr_copy(u32 kind,u32 destination,u32 source,u32 bytes){
    return pc_mr_native_image_copy(&feature()->mr.parameters.published,kind,destination,source,bytes);
}
__attribute__((visibility("default")))
int cp_precapture_mr_images_clear(u32 control,u32 work){
    return pc_mr_native_images_clear(&feature()->mr.parameters.published,control,work);
}
static u32 cp_precapture_queue_configure_native(void){
    return precapture_native_queue_reconfigure(&feature()->runtime.retention,(u32*)(P)0x1a45c70u);
}
#if PRECAPTURE_FLIGHT_RECORDER
static int flight_frame_drop(u32,u32,u32,u32);
static void flight_pool_sample(u32,u32*);
void precapture_flight_arm(void){
    __atomic_store_n(&feature()->flight_armed,1u,__ATOMIC_RELEASE);
}
/* Poll the existing cache only after CAP actually receives request13. These
 * are asynchronous samples, not a claim about an atomic parameter object. */
static void flight_parameter_sample(void){
    struct precapture_feature *s=feature();
    if(!__atomic_load_n(&s->flight_capture_started,__ATOMIC_ACQUIRE))return;
    const volatile u8 *p=(const void*)(P)0x171f4d8u;
    u32 sample[4]={*(const volatile u32*)(p+16),*(const volatile u32*)(p+0x160),
        p[0xd9c]|((u32)p[0xd97]<<8)|(*(const volatile u32*)(p+4)<<16),
        *(const volatile u32*)p};
    if(s->flight_parameter_seen&&sample[0]==s->flight_parameter[0]&&sample[1]==s->flight_parameter[1]&&
       sample[2]==s->flight_parameter[2]&&sample[3]==s->flight_parameter[3])return;
    for(u32 i=0;i<4;i++)s->flight_parameter[i]=sample[i];
    s->flight_parameter_seen=1;
    precapture_flight_record(PC_FLIGHT_PARAMETER,sample[0],sample[1],sample[2],sample[3]);
}
/* Reuse the qualified phase5 descriptor callbacks. Read before forwarding:
 * an original callback may release the holder/Frame. No references or pixel
 * buffers are touched. Keep the first Frame plus the first native class4
 * candidate independently; earlier class3 frames must not hide class4. */
static void flight_frame_sample(u32 index,u32 holder,u32 *copied){
    copied[0]=0;
    struct precapture_feature *s=feature();
    if(!__atomic_load_n(&s->flight_capture_started,__ATOMIC_ACQUIRE)||!holder)return;
    u32 zero=0;
    if(!__atomic_compare_exchange_n(&s->flight_frame_lock,&zero,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)){
        __atomic_fetch_add(&s->flight_frame_skipped,1,__ATOMIC_RELAXED);return;
    }
    u32 frame=*(const u32*)(P)holder,vt=frame?*(const u32*)(P)frame:0;
    if(vt!=FW_FRAME_VTABLE&&vt!=(u32)(P)(s->flight_frame_vtable+2)){
        /* Unknown/null object: record only the live pointer prefix. */
        if(!s->flight_unknown_seen){
            s->flight_unknown_seen=1;
            precapture_flight_record(PC_FLIGHT_FRAME_ROUTE,holder,frame,index|0x80000000u,vt);
        }
    }else{
        const u8 *p=(const void*)(P)frame;
        u32 counter=*(const u32*)(p+0x208),phase=*(const u8*)(P)(holder+39u);
        u32 marker=*(const u32*)(p+0x66e8),cls=*(const u32*)(p+0xbb4);
        u32 kind=*(const u32*)(p+0x5c10),error=*(const u32*)(p+0x617c);
        copied[0]=frame;copied[1]=counter;copied[2]=index|(phase<<8);
        s->flight_frame_callbacks++;
        if(marker==3u)s->flight_end_markers++;
        if(cls<16u)s->flight_class_mask|=1u<<cls;
        for(u32 i=0;i<2;i++){
            if(i==1u&&cls!=4u)continue;
            u32 *row=s->flight_frame[i];
            if(row[0]&&(row[0]!=frame||row[1]!=counter))continue;
            /* Original C2 class producer reads these live input words.
             * Preserve raw values; their user-facing meanings are unbound. */
            s->flight_frame_inputs[i][0]=*(const u32*)(p+0x54);
            s->flight_frame_inputs[i][1]=*(const u32*)(p+0x98);
            const u32 offsets[6]={0x1698u,0x5c08u,0x6078u,0xba8u,0xc68u,0xc6au};
            for(u32 j=0;j<6;j++)s->flight_frame_details[i][j]=j<4?
                *(const u32*)(p+offsets[j]):p[offsets[j]];
            const u32 class_offsets[8]={0x210u,0x5764u,0xa0du,0xbb8u,0x38u,0x3cu,0x54u,0x98u};
            for(u32 j=0;j<8;j++)s->flight_class_inputs[i][j]=(j==2u||j==3u)?
                p[class_offsets[j]]:*(const u32*)(p+class_offsets[j]);
            u32 route=index|(phase<<8);
            if(!row[0]||row[2]!=route||row[3]!=marker||row[4]!=cls||row[5]!=kind||row[6]!=error){
                row[0]=frame;row[1]=counter;row[2]=route;row[3]=marker;row[4]=cls;row[5]=kind;row[6]=error;
                if(!i||s->flight_frame[0][0]!=frame||s->flight_frame[0][1]!=counter){
                    precapture_flight_record(PC_FLIGHT_FRAME_ROUTE,holder,frame,route,counter);
                    precapture_flight_record(PC_FLIGHT_FRAME_CLASS,marker,cls,kind,error);
                }
            }
        }
        if(cls==4u){
            u32 *ledger=0;
            for(u32 i=0;i<s->flight_frames_count;i++)if(s->flight_frames[i][0]==frame&&s->flight_frames[i][1]==counter){ledger=s->flight_frames[i];break;}
            if(!ledger&&s->flight_frames_count<PC_FLIGHT_FRAME_CAPACITY){
                ledger=s->flight_frames[s->flight_frames_count++];ledger[1]=counter;
                ledger[6]=0xffffffffu;ledger[9]=s->runtime.state.generation;
                __atomic_store_n(ledger,frame,__ATOMIC_RELEASE);
            }
            if(ledger){
                ledger[2]=marker;ledger[3]=cls;ledger[4]=kind;ledger[5]=error;
                if(index&0x10000u)ledger[14]|=1u<<(16u+(index&7u));
                else if(phase<16u)ledger[14]|=1u<<phase;
                if(ledger[6]==0xffffffffu){
                    u32 handle=*(const u32*)(p+0x5adcu),sample[5];flight_pool_sample(handle,sample);
                    if(sample[4]){ledger[6]=handle;ledger[7]=sample[0];ledger[8]=sample[1];}
                }
            }else s->flight_frames_overflow++;
            u32 expected=FW_FRAME_VTABLE;
            if(ledger&&(__atomic_compare_exchange_n((u32*)(P)frame,&expected,(u32)(P)(s->flight_frame_vtable+2),0,__ATOMIC_RELEASE,__ATOMIC_RELAXED)||
                expected==(u32)(P)(s->flight_frame_vtable+2)))ledger[15]|=2u;
        }
        if(cls!=4u&&s->flight_frame[0][0]==frame&&s->flight_frame[0][1]==counter){
            /* The first observed ordinary Frame also needs a real Drop
             * receipt. It does not occupy or impersonate a RAW ledger row. */
            u32 expected=FW_FRAME_VTABLE;
            if(__atomic_compare_exchange_n((u32*)(P)frame,&expected,(u32)(P)(s->flight_frame_vtable+2),0,__ATOMIC_RELEASE,__ATOMIC_RELAXED))s->flight_first_drop_bound=1;
        }
        if((index&0x10000u)&&((index&65535u)==3u||(index&65535u)==4u)){
            const u32 offsets[6]={0x12cu,0xecu,0xdcu,0xfcu,0x1bcu,0xb4u};
            u32 keys[8]={frame,counter};
            for(u32 i=0;i<6;i++)keys[2+i]=*(const u32*)(p+0x5c58u+offsets[i]);
            u32 changed=0;for(u32 i=0;i<8;i++)changed|=keys[i]!=s->flight_raw_keys[i];
            if(changed){
                for(u32 i=0;i<8;i++)s->flight_raw_keys[i]=keys[i];
                precapture_flight_record(PC_FLIGHT_RAW_KEYS_A,frame,keys[2],keys[3],keys[4]);
                precapture_flight_record(PC_FLIGHT_RAW_KEYS_B,frame,keys[5],keys[6],keys[7]);
            }
            s->flight_raw_calls++;
        }
    }
    __atomic_store_n(&s->flight_frame_lock,0,__ATOMIC_RELEASE);
}
static int flight_frame_drop(u32 frame,u32 b,u32 c,u32 d){
    struct precapture_feature*s=feature();
    u32 counter=*(const u32*)(P)(frame+0x208u),refs=*(const u32*)(P)(frame+4u);
    s->flight_drop[0]=frame;s->flight_drop[1]=counter;s->flight_drop[2]=refs;__atomic_fetch_add(s->flight_drop+4,1,__ATOMIC_RELAXED);
    u32 *ledger=0;
    for(u32 i=0;i<s->flight_frames_count;i++)if(s->flight_frames[i][0]==frame&&s->flight_frames[i][1]==counter){ledger=s->flight_frames[i];break;}
    if(ledger){__atomic_fetch_add(ledger+10,1,__ATOMIC_RELAXED);ledger[12]=refs;}
    precapture_flight_record(PC_FLIGHT_DROP_BEFORE,frame,counter,refs,0);
    int(*original)(u32,u32,u32,u32)=(void*)(P)frame_methods[3];
    int result=original(frame,b,c,d);
    /* Frame may have been destroyed. Only copied identity is used here. */
    s->flight_drop[3]=(u32)result;__atomic_fetch_add(s->flight_drop+5,1,__ATOMIC_RELAXED);
    if(ledger){__atomic_fetch_add(ledger+11,1,__ATOMIC_RELAXED);ledger[13]=(u32)result;}
    precapture_flight_record(PC_FLIGHT_DROP_AFTER,frame,counter,refs,(u32)result);
    return result;
}
static void flight_pool_sample(u32 handle,u32 *out){
    for(u32 i=0;i<5;i++)out[i]=0;
    if(handle&0xffff0000u||(handle&1023u)==1023u)return;
    const volatile u8*p=(const void*)(P)(FW_POOL+64u*(handle&1023u));
    out[0]=*(const volatile u32*)p;out[1]=*(const volatile u32*)(p+4);
    out[2]=*(const volatile unsigned short*)(p+8);out[3]=*(const volatile unsigned short*)(p+12);
    out[4]=out[1]!=0xffffffffu&&p[11]==((handle>>10)&31u);
}
static int flight_resource_release(u32 message,u32 b,u32 c,u32 d){
    struct precapture_feature*s=feature();u32 *r=s->flight_resource;
    u32(*length)(const void*)=(void*)(P)FW_MESSAGE_LENGTH;
    u32 bytes=length((const void*)(P)message),handle=0xffffffffu;
    u32 observe=s->flight_capture_started&&bytes>=24u&&*(const unsigned short*)(P)message==0x23u;
    u32 release=observe&&(*(const unsigned short*)(P)(message+22u)==0u||*(const unsigned short*)(P)(message+22u)==2u);
    u32 detailed=0;
    if(observe){
        handle=*(const u32*)(P)(message+8u);r[0]++;
        r[2]=*(const u32*)(P)message;r[3]=handle;r[4]=*(const u32*)(P)(message+20u);
        if(release)flight_pool_sample(handle,r+8);else for(u32 i=8;i<13;i++)r[i]=0;
        /* General ISP/display resource traffic must not consume the entire
         * immutable prefix before the first capture Frame. Keep its totals
         * and last state, a small baseline, and every owned-Frame receipt. */
        detailed=r[0]<=8u;
        for(u32 i=0;i<s->flight_frames_count;i++){
            const u32 *row=s->flight_frames[i];
            if(row[6]==handle&&r[12]&&row[7]==r[8]&&row[8]==r[9])detailed=1;
        }
        if(detailed)precapture_flight_record(PC_FLIGHT_RESOURCE_BEFORE,r[2],handle,r[4],r[8+4]);
    }
    int(*original)(u32,u32,u32,u32)=(void*)(P)FW_RESOURCE_CALLBACK;
    int result=original(message,b,c,d);
    if(observe){
        r[1]++;r[5]=*(const u32*)(P)message;r[6]=*(const u32*)(P)(message+12u);
        r[7]=*(const u32*)(P)(message+4u);
        if(release)flight_pool_sample(handle,r+13);else for(u32 i=13;i<18;i++)r[i]=0;
        /* Keep acknowledgement and last Frame reference as separate facts.
         * No controller completion or resource release is synthesized. */
        u32 echoed=r[4]&65535u;
        u32 acknowledged=r[5]==0x8023u&&r[6]==handle&&(r[7]>>16)==echoed&&
            !*(const unsigned short*)(P)(message+10u);
        if(acknowledged&&r[10]&&r[12]&&r[17]&&r[8]==r[13]&&r[9]==r[14]&&!r[15]&&!r[16])
            for(u32 i=0;i<s->flight_frames_count;i++){
                u32 *row=s->flight_frames[i];
                if(row[6]==handle&&row[7]==r[8]&&row[8]==r[9])row[15]|=1u;
            }
        if(detailed||(release&&!acknowledged))precapture_flight_record(PC_FLIGHT_RESOURCE_AFTER,r[5],r[6],r[7],(u32)result);
    }
    return result;
}
static void flight_stage_begin(const u32 *copied){
    if(!copied[0])return;
    u32 *state=feature()->flight_stage_calls;
    __atomic_fetch_add(state,1,__ATOMIC_RELAXED);
    state[2]=copied[0];state[3]=copied[1];state[4]=copied[2];
    precapture_flight_record(PC_FLIGHT_STAGE_BEGIN,copied[0],copied[1],copied[2],0);
}
static void flight_stage_return(const u32 *copied,u32 result){
    if(!copied[0])return;
    u32 *state=feature()->flight_stage_calls;
    __atomic_fetch_add(state+1,1,__ATOMIC_RELAXED);
    state[5]=copied[0];state[6]=copied[2];state[7]=result;
    /* The original may destroy both Frame and holder. Only stack copies
     * survive across it; no dereference of either object occurs here. */
    precapture_flight_record(PC_FLIGHT_STAGE_RETURN,copied[0],copied[1],copied[2],result);
}
static __attribute__((noinline)) int flight_stage(u32 index,u32 a,u32 b,u32 c,u32 d){
    u32 copied[3];flight_frame_sample(index,a,copied);flight_stage_begin(copied);
    int(*original)(u32,u32,u32,u32)=(void*)(P)stage_table[index*5u+2u];
    int result=original(a,b,c,d);flight_stage_return(copied,(u32)result);return result;
}
#define FLIGHT_STAGE(N) static int flight_stage##N(u32 a,u32 b,u32 c,u32 d){return flight_stage(N,a,b,c,d);}
FLIGHT_STAGE(0) FLIGHT_STAGE(1) FLIGHT_STAGE(2) FLIGHT_STAGE(3) FLIGHT_STAGE(4)
FLIGHT_STAGE(5) FLIGHT_STAGE(6) FLIGHT_STAGE(7) FLIGHT_STAGE(8) FLIGHT_STAGE(9)
static __attribute__((noinline)) int flight_raw_stage(u32 index,u32 a,u32 b,u32 c,u32 d){
    u32 copied[3];flight_frame_sample(index|0x10000u,a,copied);flight_stage_begin(copied);
    int(*original)(u32,u32,u32,u32)=(void*)(P)raw_stage_table[index*5u+2u];
    int result=original(a,b,c,d);flight_stage_return(copied,(u32)result);return result;
}
#define RAW_STAGE(N) static int flight_raw##N(u32 a,u32 b,u32 c,u32 d){return flight_raw_stage(N,a,b,c,d);}
RAW_STAGE(0) RAW_STAGE(1) RAW_STAGE(2) RAW_STAGE(3)
RAW_STAGE(4) RAW_STAGE(5) RAW_STAGE(6) RAW_STAGE(7)
static u32 flight_wrapper(u32 i){
    return feature()->flight_wrappers[i];
}
int precapture_flight_attach_frames(void){
    struct precapture_feature *s=feature();
    if(s->flight_frames_attached)return -16;
    u32 *table=(void*)(P)FW_STAGE_TABLE;
    for(u32 i=0;i<50;i++)if(table[i]!=stage_table[i])return -116;
    for(u32 i=0;i<40;i++)if(((const u32*)(P)PC_RAW_STAGE_TABLE)[i]!=raw_stage_table[i])return -116;
    for(u32 i=0;i<4;i++)if(((const u32*)(P)FW_FRAME_VTABLE)[i]!=frame_methods[i])return -116;
    for(u32 i=0;i<8;i++)if(((const u32*)(P)(FW_FRAME_DROP&~1u))[i]!=frame_drop_prefix[i]||
        ((const u32*)(P)(FW_RESOURCE_CALLBACK&~1u))[i]!=resource_prefix[i])return -116;
    u32 node=*(const u32*)(P)FW_RESOURCE_ROOT;
    if(!node||(node&3u)||((const u32*)(P)node)[5]!=FW_RESOURCE_CALLBACK||((const u32*)(P)node)[6]||
       *(const u32*)(P)FW_POOL_ROOT!=FW_POOL)return -116;
    s->flight_service_node=node;
    for(u32 i=0;i<19;i++){
        u32 *slot=i<10u?table+5u*i+2u:i<18u?(u32*)(P)PC_RAW_STAGE_TABLE+5u*(i-10u)+2u:(u32*)(P)(node+20u);
        u32 expected=i<10u?stage_table[5u*i+2u]:i<18u?raw_stage_table[5u*(i-10u)+2u]:FW_RESOURCE_CALLBACK;
        u32 target=i<10u?flight_wrapper(i):i<18u?s->flight_raw_wrappers[i-10u]:(u32)(P)flight_resource_release;
        if(!__atomic_compare_exchange_n(slot,&expected,target,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED)){
            precapture_flight_detach_frames();return -116;
        }
        s->flight_binding_mask|=1u<<i;
    }
    s->flight_frames_attached=1;return 0;
}
int precapture_flight_detach_frames(void){
    struct precapture_feature *s=feature();
    if(!s->flight_binding_mask)return -16;
    int status=0;
    for(u32 i=0;i<19;i++)if(s->flight_binding_mask&(1u<<i)){
        u32 *slot=i<10u?(u32*)(P)FW_STAGE_TABLE+5u*i+2u:i<18u?(u32*)(P)PC_RAW_STAGE_TABLE+5u*(i-10u)+2u:(u32*)(P)(s->flight_service_node+20u);
        u32 expected=i<10u?flight_wrapper(i):i<18u?s->flight_raw_wrappers[i-10u]:(u32)(P)flight_resource_release;
        u32 original=i<10u?stage_table[5u*i+2u]:i<18u?raw_stage_table[5u*(i-10u)+2u]:FW_RESOURCE_CALLBACK;
        if(__atomic_compare_exchange_n(slot,&expected,original,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED))s->flight_binding_mask&=~(1u<<i);
        else status=-116;
    }
    s->flight_frames_attached=!!s->flight_binding_mask;return status;
}
void precapture_flight_record(u32 event,u32 a,u32 b,u32 c,u32 d){
    struct precapture_feature *s=feature();
    if(!__atomic_load_n(&s->flight_armed,__ATOMIC_ACQUIRE))return;
    const volatile u32 *q=(const void*)(P)0x1a45c70u;
    u32 count=q[3];
    if(event==PC_FLIGHT_SELECT){
        /* Only the serialized native arbitration owner writes this sample.
         * Repeated empty decisions must not consume the capture window. */
        u32 *last=s->flight_last_selection;
        if(last[0]==a&&last[1]==b&&last[2]==c&&last[3]==d&&s->flight_last_qcount==count)return;
        last[0]=a;last[1]=b;last[2]=c;last[3]=d;s->flight_last_qcount=count;
    }
    u32 ticket=__atomic_fetch_add(&s->flight_reserved,1u,__ATOMIC_RELAXED)+1u;
    if(ticket>PC_FLIGHT_EVENT_CAPACITY)return;
    u32 *row=s->flight[ticket-1u];
    row[1]=event;row[2]=a;row[3]=b;row[4]=c;row[5]=d;
    row[6]=*(const volatile u32*)(P)(0x1a52c14u+0x24u);
    row[7]=count;row[8]=q[6];row[9]=q[7]|(q[5]<<16);
    __atomic_store_n(row,ticket,__ATOMIC_RELEASE);
}
static void flight_snapshot(u32 *out){
    struct precapture_feature*s=feature();
    const struct precapture_backend_state*b=&s->runtime.state;
    const volatile u32*q=(const void*)(P)0x1a45c70u;
    const volatile u8*p=(const void*)(P)0x171f4d8u;
    for(u32 i=0;i<PC_FLIGHT_SNAPSHOT_WORDS;i++)out[i]=0;
    out[0]=1;out[1]=b->control.enabled;out[2]=b->requested;out[3]=b->generation;
    out[4]=b->cancel_sent;out[5]=b->fault;out[6]=b->control.stage;
    out[7]=b->control.duration_ms;out[8]=b->control.trigger;
    out[9]=q[3];out[10]=q[5];out[11]=q[6];out[12]=q[7];
    out[13]=*(const volatile unsigned short*)(P)0x1a53496u;
    out[14]=*(const volatile u32*)(P)(0x1a52c14u+0x24u);
    out[15]=s->flight_capture_started;
    out[16]=*(const volatile u32*)p;out[17]=*(const volatile u32*)(p+4);
    out[18]=*(const volatile u32*)(p+16);out[19]=*(const volatile u32*)(p+0x160);
    out[20]=p[0xd9c];out[21]=p[0xd97];
    out[22]=s->flight_class_mask;out[23]=s->flight_frame_callbacks;
    out[24]=s->flight_frame_skipped;out[25]=s->flight_frames_attached;
    for(u32 n=0;n<2;n++){
        u32 *dst=out+26u+n*15u;
        for(u32 i=0;i<7;i++)dst[i]=s->flight_frame[n][i];
        dst[7]=s->flight_frame_inputs[n][0];dst[8]=s->flight_frame_inputs[n][1];
        for(u32 i=0;i<6;i++)dst[9+i]=s->flight_frame_details[n][i];
    }
    for(u32 i=0;i<8;i++)out[56+i]=s->flight_raw_keys[i];
    for(u32 i=0;i<18;i++)out[64+i]=s->flight_resource[i];
    for(u32 i=0;i<6;i++)out[82+i]=s->flight_drop[i];
    out[88]=s->flight_raw_calls;out[89]=s->flight_end_markers;
    out[90]=(s->flight_binding_mask>>10)&255u;out[91]=s->flight_binding_mask;
    out[92]=s->flight_service_node;out[93]=s->completed_count;
    out[94]=s->flight_binding_mask&1023u;out[95]=s->flight_reserved;
    out[96]=s->flight_frames_count;out[97]=s->flight_frames_overflow;out[98]=5u|(s->flight_first_drop_bound<<1);out[99]=PC_FLIGHT_FRAME_CAPACITY;
    const volatile u8 *flags=(const void*)(P)0x1a533a4u;
    out[100]=p[0x340]; /* Raw cache byte, not yet a named parameter binding. */
    out[101]=flags[0xf0];out[102]=flags[0xf1];out[103]=flags[0x6a];
    out[104]=q[1];out[105]=q[2];out[106]=q[4];out[107]=q[0];
    out[108]=s->runtime.retention.previous_policy;out[109]=s->runtime.retention.previous_limit;
    out[110]=s->runtime.retention.duration_ms;out[111]=s->runtime.retention.generation;
    /* Append raw producer inputs without changing the existing ledger ABI.
     * Frame values are copied while its original callback still owns it;
     * globals are asynchronous query-time samples, explicitly separate. */
    for(u32 n=0;n<2;n++)for(u32 i=0;i<8;i++)out[368u+8u*n+i]=s->flight_class_inputs[n][i];
    const volatile u8 *master=(const void*)(P)0x165a720u;
    out[384]=*(const volatile u32*)(master+0x128);
    out[385]=*(const volatile u32*)(master+0x138);
    out[386]=*(const volatile u32*)(p+0x150);
    out[387]=*(const volatile u32*)(p+0x160);
    out[388]=*(const volatile u32*)(P)0x1a3ab38u;
    out[389]=*(const volatile u8*)(P)0x1ac56ceu;
    out[390]=flags[0x6f];
    out[391]=*(const volatile u8*)(P)0x1733bbcu;
    for(u32 i=0;i<8;i++)out[392+i]=s->flight_stage_calls[i];
    for(u32 n=0;n<s->flight_frames_count;n++){
        const u32 *row=s->flight_frames[n];u32 *dst=out+112u+16u*n;
        dst[0]=__atomic_load_n(row,__ATOMIC_ACQUIRE);
        for(u32 i=1;i<16;i++)dst[i]=row[i];
    }
}
int precapture_flight_private_message(const u8 *message){
    const u32 *m=(const void*)message;
    if(m[0]!=0)return 0;
    u32(*length)(const void*)=(void*)(P)0xbec28fu;
    u32 bytes=length(message);
    if(bytes<8u||m[1]!=PC_FLIGHT_BULK_EVENT)return 0;
    u32(*origin)(const void*)=(void*)(P)0xbec02bu;
    int(*reply)(const void*,u32,u32)=(void*)(P)0x8daa15u;
    struct precapture_feature*s=feature();
    /* A private malformed query must never reach the native event table. */
    if(bytes!=32u||origin(message)!=0x80020002u)return -22;
    u32 *out=s->flight_bulk_reply;
    for(u32 i=0;i<PC_FLIGHT_BULK_BYTES/4u;i++)out[i]=0;
    out[0]=0x41720001u;out[1]=m[2];out[2]=PC_FLIGHT_BULK_MAGIC;out[3]=PC_FLIGHT_BULK_ABI;
    out[5]=s->flight_owner;out[6]=s->flight_nonce;out[8]=m[5];
    out[9]=__atomic_load_n(&s->flight_reserved,__ATOMIC_RELAXED);
    out[10]=PC_FLIGHT_EVENT_CAPACITY;out[11]=PC_FLIGHT_SNAPSHOT_WORDS;
    if(m[3]!=s->flight_owner||m[4]!=s->flight_nonce||m[6]!=PC_FLIGHT_BULK_MAGIC||
       m[7]!=PC_FLIGHT_BULK_BYTES||m[5]>PC_FLIGHT_EVENT_CAPACITY){
        out[4]=(u32)-22;out[7]=PC_FLIGHT_BULK_BYTES;out[15]=PC_FLIGHT_BULK_HEADER_WORDS*4u;
    }else{
        flight_snapshot(out+PC_FLIGHT_BULK_HEADER_WORDS);
        u32 count=out[9];if(count>PC_FLIGHT_EVENT_CAPACITY)count=PC_FLIGHT_EVENT_CAPACITY;
        u32 cursor=m[5],copied=0;
        while(cursor<count&&copied<PC_FLIGHT_BULK_EVENTS){
            const u32 *row=s->flight[cursor];
            if(__atomic_load_n(row,__ATOMIC_ACQUIRE)!=cursor+1u)break;
            u32 *dst=out+PC_FLIGHT_BULK_HEADER_BYTES/4u+10u*copied;
            for(u32 i=0;i<10;i++)dst[i]=row[i];
            copied++;cursor++;
        }
        out[12]=copied;out[13]=cursor;
        out[15]=PC_FLIGHT_BULK_HEADER_BYTES+40u*copied;
        /* Always exercise the full native reply extent, including the
         * initial OFF read. Padding is defined zero and is never an event. */
        out[7]=PC_FLIGHT_BULK_BYTES;
        out[14]=s->flight_binding_mask;
    }
    return reply(out,out[7],0x80020002u)?-5:1;
}
__attribute__((visibility("hidden")))
void precapture_flight_native_message(const u8 *message){
    u32 command=(u32)message[2]|(u32)message[3]<<8;
    if(command!=0x4038u&&command!=0x4039u&&command!=0x403du)return;
    u32(*size)(const void*)=(void*)(P)0xbec28fu;
    if(size(message)<16u)return;
    u32 value=command==0x403du?*(const u32*)(message+8):message[8];
    if(command==0x4038u&&value==13u&&__atomic_load_n(&feature()->flight_armed,__ATOMIC_ACQUIRE))
        __atomic_store_n(&feature()->flight_capture_started,1u,__ATOMIC_RELEASE);
    if(command==0x403du){
        struct precapture_feature *s=feature();
        if(!__atomic_load_n(&s->flight_armed,__ATOMIC_ACQUIRE))return;
        u32 flag=message[12]!=0;
        if((s->flight_cancel_seen&value)==value&&
            (s->flight_cancel_mask&value)==(flag?value:0u))return;
        s->flight_cancel_seen|=value;
        if(flag)s->flight_cancel_mask|=value;else s->flight_cancel_mask&=~value;
    }
    /* Native CAP messages have the original allocation prefix. Observe the
     * same origin word as bec02a, without a second accessor invocation. */
    precapture_flight_record(PC_FLIGHT_CAP_RECEIVE,command,
        value,command==0x403du?message[12]:0u,*(const u32*)(message-12));
}
#endif
struct pc_native_bridge *precapture_feature_bridge(void){return &feature()->native;}
u32 precapture_feature_controller_vtable(void){return (u32)(P)(feature()->native.controller_vtable+2);}
static u32 read_word(const u8 *p){return (u32)p[0]|(u32)p[1]<<8|(u32)p[2]<<16|(u32)p[3]<<24;}
static int control_reply(const void *data,u32 bytes,u32 origin){
    /* Called by the existing backend only after its matched native phases.
     * Publish its real completion locally; the outer RPC is asynchronous. */
    const u8 *p=data;
    if(bytes!=12u||p[0]!=1u||p[2]!=0x73u||p[3]!=0x41u)return -22;
    struct precapture_feature *s=feature();
    s->completed_context=read_word(p+4);s->completed_status=read_word(p+8);
    s->completed_origin=origin;s->completed_count++;
    precapture_flight_record(PC_FLIGHT_COMPLETE,s->completed_context,s->completed_status,origin,s->runtime.state.generation);
    return 0;
}
static int publish_bridges(struct precapture_feature *s){
#if PC_GATEWAY_COUNT
    const struct cp_native_hook_directory *d=*(const struct cp_native_hook_directory *const*)(P)CP_NATIVE_HOOK_ROOT;
    if(!s->native.attached||!d)return -95;
    if(d->addresses[0]!=(u32)(P)&s->runtime||d->addresses[1]!=(u32)(P)cp_precapture_reference_native||
       d->addresses[2]!=(u32)(P)cp_precapture_arbitration_native||d->addresses[3]!=(u32)(P)cp_precapture_release_native)return -116;
    /* Exact changed-byte admission once at publication, never per frame. */
    for(u32 i=0;i<PC_GATEWAY_COUNT;i++){
        const u32 *w=pc_gateway_windows+3u*i;
        const volatile u8 *loaded=(const void*)(P)w[0];
        for(u32 j=0;j<w[2];j++)if(loaded[j]!=pc_gateway_bytes[w[1]+j])return -116;
    }
    s->bridges=REQUIRED_BRIDGES;
    return 0;
#else
    (void)s;return -95;
#endif
}
__attribute__((visibility("hidden")))
int precapture_feature_ready(void){
    struct precapture_feature *s=feature();
    return s->abi==1u&&s->native.attached&&s->bridges==REQUIRED_BRIDGES;
}
#ifdef PRECAPTURE_FIXED_RESIDENT
static int resident_reply(const void *data,u32 bytes,u32 origin){
    const u8 *p=data;
    if(bytes==12u&&p[0]==1u&&p[2]==0x73u&&p[3]==0x41u){
        int status=control_reply(data,bytes,origin);if(status)return status;
    }
    int(*reply)(const void*,u32,u32)=(void*)(P)0x8daa15u;
    return reply(data,bytes,origin);
}
#endif
static void native_reference_notice(void *unused,u32 enabled,u32 request,u32 context,u32 parameter){
    (void)unused;
    void(*notice)(u32,u32,u32,u32)=(void*)(P)0xae3ccbu;
    notice(enabled,request,context,parameter);
}
__attribute__((visibility("hidden")))
u32 cp_precapture_select_native(const u8 *table,u32 owner){
    u32(*original)(const void*)=(void*)(P)0xae117du;
    u32 selected=original(table);
    struct precapture_feature *s=feature();
    struct precapture_backend_state *b=&s->runtime.state;
    struct precapture_arbitration_view view;
    view.owner=owner;
    view.active=!!(b->control.enabled||b->requested||b->cancel_sent||b->control.stage);
    view.candidate=selected;view.current=*(const u32*)(P)(owner+16u);
    view.table=table;view.table_bytes=0xf4u;
    view.notice=native_reference_notice;view.notice_context=0;
    int status=precapture_arbitration_step(&s->arbitration,&view,&selected);
    precapture_flight_record(PC_FLIGHT_SELECT,view.candidate,view.current,selected,(u32)status);
    if(status<0){s->arbitration.fault=1;b->fault=1;return view.current;}
    return selected;
}
__attribute__((visibility("hidden")))
void cp_precapture_legacy_notice(u32 enabled,u32 request,u32 context,u32 unused){
    (void)unused;
    /* Both replaced C2 calls supply parameter0. The donor-matched step has
     * already emitted every edge while it owns arbitration. */
    if(!feature()->arbitration.suppress)native_reference_notice(0,enabled,request,context,0);
}
__attribute__((visibility("hidden")))
int cp_precapture_queue(const u8 *root,const u8 *message){
    return precapture_runtime_queue(&feature()->runtime,PRECAPTURE_RUNTIME_ACCEPTED_TAG,root,message);
}
__attribute__((visibility("hidden")))
int cp_precapture_replay(const u8 *controller,const u32 *event){
    return precapture_runtime_replay(precapture_feature_runtime(),PRECAPTURE_RUNTIME_ACCEPTED_TAG,controller,event);
}
__attribute__((visibility("hidden")))
int cp_precapture_button(const u8 *controller){
    return precapture_runtime_button(precapture_feature_runtime(),PRECAPTURE_RUNTIME_ACCEPTED_TAG,controller);
}
__attribute__((visibility("hidden")))
u32 cp_precapture_reference(u32 flags,u32 pressed,u32 recording){
    u32 result=precapture_runtime_reference(precapture_feature_runtime(),PRECAPTURE_RUNTIME_ACCEPTED_TAG,flags,pressed,recording);
    precapture_flight_record(PC_FLIGHT_REFERENCE,flags,pressed,recording,result);
    return result;
}
__attribute__((visibility("default")))
int cp_precapture_initialize(void *storage){
    struct precapture_feature *s=storage;
    if((P)storage!=(P)precapture_feature_state_word)return -116;
    int status=precapture_target_runtime_initialize(&s->runtime,PRECAPTURE_RUNTIME_ACCEPTED_TAG);
    if(status<0)return status;
    s->parameters.memory.allocate=(void*)(P)0x618aecu;
    s->parameters.memory.release=(void*)(P)0x618b8cu;
    pc_parameter_native_sync_initialize(&s->parameters.sync);
    if(!s->abi)for(u32 i=0;i<16u;i++)s->parameters.prepared_count[i]=0xffffu;
    pc_native_mr_initialize(&s->mr);
    s->callbacks.abi=CP_NATIVE_CONTROL_CALLBACK_ABI;
    s->callbacks.frame_parameter=(u32)(P)cp_precapture_frame_parameter_native;
    s->callbacks.parameter_dispatch=(u32)(P)cp_precapture_parameter_dispatch_native;
    s->callbacks.reference=(u32)(P)cp_precapture_reference_native;
    s->callbacks.queue_configure=(u32)(P)cp_precapture_queue_configure_native;
#ifdef PRECAPTURE_FIXED_RESIDENT
    s->runtime.operations.reply=resident_reply;
#else
    s->runtime.operations.reply=control_reply;
#endif
#if PRECAPTURE_FLIGHT_RECORDER
    s->flight_wrappers[0]=(u32)(P)flight_stage0;s->flight_wrappers[1]=(u32)(P)flight_stage1;
    s->flight_wrappers[2]=(u32)(P)flight_stage2;s->flight_wrappers[3]=(u32)(P)flight_stage3;
    s->flight_wrappers[4]=(u32)(P)flight_stage4;s->flight_wrappers[5]=(u32)(P)flight_stage5;
    s->flight_wrappers[6]=(u32)(P)flight_stage6;s->flight_wrappers[7]=(u32)(P)flight_stage7;
    s->flight_wrappers[8]=(u32)(P)flight_stage8;s->flight_wrappers[9]=(u32)(P)flight_stage9;
    s->flight_raw_wrappers[0]=(u32)(P)flight_raw0;s->flight_raw_wrappers[1]=(u32)(P)flight_raw1;
    s->flight_raw_wrappers[2]=(u32)(P)flight_raw2;s->flight_raw_wrappers[3]=(u32)(P)flight_raw3;
    s->flight_raw_wrappers[4]=(u32)(P)flight_raw4;s->flight_raw_wrappers[5]=(u32)(P)flight_raw5;
    s->flight_raw_wrappers[6]=(u32)(P)flight_raw6;s->flight_raw_wrappers[7]=(u32)(P)flight_raw7;
    for(u32 i=0;i<2;i++)s->flight_frame_vtable[i]=frame_type_header[i];
    for(u32 i=0;i<4;i++)s->flight_frame_vtable[i+2]=frame_methods[i];
    s->flight_frame_vtable[5]=(u32)(P)flight_frame_drop;
#endif
    s->abi=1;
    return 0;
}
__attribute__((visibility("default")))
int cp_precapture_request(void *storage,const u32 *m,u32 *out){
    struct precapture_feature *s=storage;
    if((P)storage!=(P)precapture_feature_state_word||s->abi!=1)return -19;
#if PRECAPTURE_FLIGHT_RECORDER
    if(!s->flight_owner){s->flight_owner=m[4];s->flight_nonce=m[5];}
    if(m[6]==8u){
        u32 ticket=m[7];
        if(!ticket||ticket>PC_FLIGHT_EVENT_CAPACITY)return -22;
        const u32 *row=s->flight[ticket-1u];
        if(__atomic_load_n(row,__ATOMIC_ACQUIRE)!=ticket)return -11;
        for(u32 i=0;i<10;i++)out[6+i]=row[i];
        return 0;
    }
    if(m[6]==9u){
        flight_parameter_sample();
        out[6]=__atomic_load_n(&s->flight_reserved,__ATOMIC_RELAXED);
        /* ABI3 prefers the native class4 candidate, carries observed class
         * bits in capacity's upper half and preserves full classification,
         * error and original producer inputs. No extra RPC or image write.
         * This sample is asynchronous, not an atomic Frame snapshot. */
        u32 index=s->flight_frame[1][0]?1u:0u;
        const u32 *row=s->flight_frame[index];
        out[7]=PC_FLIGHT_EVENT_CAPACITY|(s->flight_class_mask<<16);out[8]=4;
        out[9]=row[0];out[10]=row[3];out[11]=row[4];out[12]=row[5];out[13]=row[6];
        out[14]=s->flight_frame_inputs[index][0];out[15]=s->flight_frame_inputs[index][1];
        return 0;
    }
#endif
    if(m[6]==1u){
        if(s->runtime.state.control.enabled||s->runtime.state.control.stage||s->runtime.state.requested||s->runtime.state.cancel_sent)return -16;
        u32 trigger=m[7]&255u,duration=m[7]>>8;
        u8 packet[16]={5,0,0x72,0x41};
        packet[8]=(u8)trigger;
        for(u32 i=0;i<4;i++)packet[12+i]=(u8)(duration>>(8u*i));
        int status=precapture_cp_setting(&s->runtime.state.control,packet,sizeof(packet));
        if(status!=1)return status;
    }else if(m[6]==2u){
        /* Read-only export discovery; this does not publish/install bridges. */
        out[6]=(u32)(P)cp_precapture_queue;
        out[7]=(u32)(P)cp_precapture_replay;
        out[8]=(u32)(P)cp_precapture_button;
        out[9]=0; /* Frame policy is the dedicated native parameter gateway. */
        out[10]=(u32)(P)cp_precapture_reference;
        out[11]=(u32)(P)precapture_runtime_retention;
        out[12]=(u32)(P)&s->runtime;
        out[13]=sizeof(*s);out[14]=s->bridges;out[15]=REQUIRED_BRIDGES;
        return 0;
    }else if(m[6]==5u){
        int status=publish_bridges(s);if(status)return status;
    }else if(m[6]==6u){
        if(m[7]>1u)return -22;
        if(s->bridges!=REQUIRED_BRIDGES)return -95;
        if(m[7]&&!s->runtime.state.control.trigger)return -22;
        u8 packet[12]={5,0,0x73,0x41};
        for(u32 i=0;i<4;i++)packet[4+i]=(u8)(m[1]>>(8u*i));
        packet[8]=(u8)m[7];
        int status=precapture_backend_begin(&s->runtime.state,&s->runtime.operations,
            (void*)(P)0x1a52b34u,packet,sizeof(packet),0x80020002u);
        if(status!=1)return status;
    }else if(m[6]==7u){
        out[6]=s->runtime.state.generation;out[7]=s->runtime.state.control.stage;
        out[8]=s->runtime.state.control.enabled;out[9]=s->runtime.state.requested;
        out[10]=s->completed_context;out[11]=s->completed_status;
        out[12]=s->completed_origin;out[13]=s->completed_count;
        out[14]=s->runtime.state.fault;out[15]=s->bridges;
        return 0;
    }else if(m[6]==4u){
        out[6]=(u32)(P)cp_precapture_reference_native;
        out[7]=(u32)(P)&s->runtime;
        out[8]=(u32)(P)cp_precapture_arbitration_native;
        out[9]=(u32)(P)cp_precapture_release_native;
        out[10]=0;out[11]=0;out[12]=0;out[13]=0;out[14]=0;out[15]=0;
        return 0;
    }else if(m[6]==3u){
        if(s->runtime.state.control.enabled||s->runtime.state.control.stage||s->runtime.state.requested||s->runtime.state.cancel_sent)return -16;
        int status=m[7]?precapture_native_bridge_attach():precapture_native_bridge_detach();
        if(status)return status;
        s->bridges=m[7]?(s->bridges|7u):(s->bridges&~7u);
    }else if(m[6]!=0u)return -22;
    const struct precapture_backend_state *b=&s->runtime.state;
    out[6]=s->abi;out[7]=b->control.enabled;out[8]=b->control.trigger;out[9]=b->control.duration_ms;
    out[10]=b->control.stage;out[11]=b->requested;out[12]=b->generation;
    out[13]=b->cancel_sent;out[14]=b->fault;out[15]=s->bridges;
    return 0;
}

#ifdef PRECAPTURE_FIXED_RESIDENT
/* Cold-copy entry: stores only, before native tasks may publish prepared
 * resources. The original fixed-region copier has already cleared state. */
__attribute__((visibility("default")))
void cp_precapture_fixed_initialize(void){
    struct precapture_feature *s=feature();
    cp_precapture_initialize(s);
    struct cp_native_hook_directory *d=(void*)(P)0x2880100u;
    d->abi=CP_NATIVE_HOOK_ABI;d->bytes=sizeof(*d);
    d->addresses[0]=(u32)(P)&s->runtime;
    d->addresses[1]=(u32)(P)cp_precapture_reference_native;
    d->addresses[2]=(u32)(P)cp_precapture_arbitration_native;
    d->addresses[3]=(u32)(P)cp_precapture_release_native;
    for(u32 i=0;i<CP_NATIVE_HOOK_SLOTS;i++)d->owners[i]=d->nonces[i]=0;
    *(volatile u32*)(P)CP_NATIVE_RELEASE_ENTRY=d->addresses[3];
    *(volatile u32*)(P)CP_NATIVE_ARBITRATION_ENTRY=d->addresses[2];
    __atomic_store_n((u32*)(P)CP_NATIVE_HOOK_ROOT,(u32)(P)d,__ATOMIC_RELEASE);
}
/* The first real private control request arrives after native owner objects
 * exist. Register through the same native attach/publish routines; ordinary
 * traffic before that continues through the original S1 dispatcher. */
__attribute__((visibility("default")))
int cp_precapture_fixed_ingress(const u8 *root,const u8 *message){
    if(!message||((P)message&3u))return -22;
    u32(*native_size)(const void*)=(void*)(P)0xbec28fu;
    u32 bytes=native_size(message);
    if(bytes<4u||bytes>0x1000u)return -22;
    u32 command=(u32)message[2]|(u32)message[3]<<8;
    if(message[0]==5u&&(command==0x4172u||command==0x4173u)){
        struct precapture_feature *s=feature();
        /* The AP's existing prepare starts with an explicit OFF setting.
         * Bind its session once; later settings never reset live rows. */
        if(command==0x4172u&&bytes==16u&&!s->lifetime.magic){
            u32(*origin)(const void*)=(void*)(P)0xbec02bu;
            if(message[1]||read_word(message+8)||read_word(message+12)||
               !read_word(message+4)||read_word(message+4)>0x7fffffffu||
               origin(message)!=0x80020002u)return -22;
        }
        int status=cp_precapture_queue(root,message);
        if(status!=1||message[1]||command!=0x4172u||bytes!=16u)return status;
        if(!s->native.attached){
            status=precapture_native_bridge_attach();
            if(status)return status;
            s->bridges|=7u;
        }
        /* Retry publication after an earlier failure without registering the
         * native proxies twice. Read-only queries never attach or publish. */
        status=publish_bridges(s);if(status)return status;
        if(!s->lifetime.magic)precapture_lifetime_initialize(read_word(message+4));
        return 1;
    }
    int (*original)(const void*,const void*)=(void*)(P)0x4b3e91u;
    return original(root,message);
}
#endif
