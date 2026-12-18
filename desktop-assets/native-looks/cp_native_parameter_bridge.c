#include "cp_runtime.h"
#include "cp_parameter_bindings.h"
#include "cp_type_policy.h"
#include "cp_flight_recorder.h"
typedef __UINTPTR_TYPE__ P;
#ifndef A7LOOK_CUSTOM_SLOTS
#define A7LOOK_CUSTOM_SLOTS 6
#endif
extern struct precapture_runtime *precapture_feature_runtime(void);
extern struct pc_parameter_bindings *precapture_feature_parameters(void);
extern u32 precapture_enable_gate(u32,u32,u32,u32);
extern u32 precapture_frame_gate(u32,u32,u32,u32,u32);

static u32 gate(u32 mode,u32 enabled){
    const volatile u8 *debug=(const void*)(P)0x1a533a4u;
    return precapture_enable_gate(mode,enabled,debug[0xf0],debug[0xf1]);
}
/* R4 is a cache pointer only at this producer. The other native caller
 * carries an integer mode in R4 and retains its original debug decision. */
u32 pc_native_frame_parameter(u32 mode,const u8 *cache,u32 caller){
    u32 enabled=precapture_feature_runtime()->state.control.enabled;
    /* 476aaa belongs to C2's legacy EndCapture debug wait. The donor's
     * corresponding EndCapture removed that call; bb5020 is a different
     * controller path, not its counterpart. Never feed control enable into
     * this wait. Preserve C2's original debug-only leaf until EndCapture's
     * full native notification routing is ported. */
    if((caller&~1u)!=0xb0e12eu)return gate(mode,0u);
    pc_parameter_capture(precapture_feature_parameters(),*(const u32*)cache,enabled);
    const volatile u8 *debug=(const void*)(P)0x1a533a4u;
    return precapture_frame_gate(*(const u32*)(cache+0x10),mode,enabled,debug[0xf0],debug[0xf1]);
}
/* Constructor-owned, before publication. The original copy writes only
 * header fields; the member delegate at Frame+8 is outside its destination.
 * The thunk tail-calls that entire copy with all original arguments intact. */
static void captured_look_id(const u8 *source,u8 *id){
    for(u32 i=0;i<4;i++)id[i]=0;
    /* Original 4716C2..4716C6 copies this exact style word to header+100.
     * It is this constructor's source, not a later menu/settings query. */
    u32 style=*(const u32*)(source+0x964);
#if A7LOOK_CUSTOM_SLOTS > 6
    u32 slot;
    if(style>=249u && style<=254u)slot=style-249u;
    else {
        /* New slots follow the original six without changing their wire
         * values; slot6 uses248.255 remains outside both valid ranges. */
        slot=254u-style;
        if(slot<6u || slot>=A7LOOK_CUSTOM_SLOTS)return;
    }
#else
    if(style<249u||style>254u)return;
#endif
    const volatile u32 *root=(const void*)(P)0x1209b40u;
    if(root[0]!=0x02a80000u)return;
    const volatile u8 *bank=(const void*)(P)root[0];
#if A7LOOK_CUSTOM_SLOTS <= 6
    u32 slot=style-249u;
#endif
    if(slot>=*(const volatile u32*)(bank+4)||!(*(const volatile u32*)(bank+8)&(1u<<slot)))return;
    const volatile u8 *text=bank+0x2000u+slot*0x3100u+0x4c0u;
    for(u32 i=0;i<4;i++)id[i]=text[i];
}
__attribute__((noinline)) void pc_native_header_look_parameter(void *header,const u8 *source){
    struct pc_parameter_bindings *s=precapture_feature_parameters();
    u32 id=*(const u32*)(source-0x28);
    u32 enabled=pc_parameter_snapshot(s,id);
    int status=pc_parameter_bind_header(s,(u8*)header-0x20,enabled);
    if(!status){
        u8 look_id[4];captured_look_id(source,look_id);
        status=pc_parameter_bind_look_id(s,(u8*)header-0x20,look_id);
    }
    precapture_flight_record(PC_FLIGHT_PARAMETER_HEADER,id,(u32)(P)header,enabled,(u32)status);
}
void pc_native_header_parameter(void *header,const u8 *source){
    pc_native_header_look_parameter(header,source);
}
u32 pc_native_processing_parameter(const void *header,u32 mode){
    return gate(mode,pc_parameter_header_enabled(precapture_feature_parameters(),header));
}
/* C2 compatibility at original4A9CF0, corresponding to A1 4F3142.
 * IMX710 has no A001/A201 capability, so its ORIGINAL snapshot byte stays
 * zero. Admit the software timeshift classification only for a type2,
 * marker2 Frame carrying its own captured enable. The original mode/kind
 * decisions after4A9CF4 still choose the class. This is not a sensor mode
 * capability override and never writes Frame+A0D/A0E or the imager table. */
u32 pc_native_timeshift_classification(const void *frame,u32 native_capability){
    const u8 *p=frame;
    if(native_capability)return native_capability;
    if(*(const u32*)(p+0x1698)!=2u||*(const u32*)(p+0x66e8)!=2u)return 0u;
    return pc_parameter_header_enabled(precapture_feature_parameters(),p+0x20);
}
/* Classification indices3/4 request sensor-specific A001/A201 profiles in
 * stock4A8B68. A software-retained IMX710 Frame keeps the original ordinary
 * sensor calculation (index0); original settings still choose its native mode.
 * Keep hardware-capable and non-owned Frames exactly on their original input.
 * This changes no mode table, capability byte or processing descriptor. */
__attribute__((visibility("default")))
u32 cp_resident_sensor_profile(const void *frame,u32 class_index){
    const u8 *p=frame;
    if((class_index==3u||class_index==4u)&&!p[0xa0d]&&
       pc_native_timeshift_classification(frame,0u))class_index=0u;
    u32 (*original)(const void*,u32)=(void*)(P)0x4a8b69u;
    return original(frame,class_index);
}
/* Return zero for the unchanged C2 prefix, candidate+1 for the missing
 * decision. The assembly adapter rejoins the ORIGINAL profile/debug tail. */
u32 pc_native_type_parameter(const void *header,u32 primary,u32 secondary,u32 context,u32 special){
    if(special)return 0;
    u32 mode=*(const u32*)((const u8*)header+0x1f0),candidate=0;
    struct precapture_native_type_inputs in={primary,secondary,context,
        pc_native_processing_parameter(header,mode)};
    /* Original A1II4.00 property02A6000C+4 is1F00: its enabled branch
     * selects native type2; with its native parameter conditions, the
     * ORIGINAL class selector chooses the dedicated prequeue descriptor.
     * C2's legacy model value0 would select
     * type1 and retain its ordinary descriptor despite feature admission.
     * Bind this missing feature decision to the donor's real profile.
     * No model-property write or final Frame-category write occurs here;
     * original primary/secondary/special and profile/debug priorities remain.
     */
    return precapture_native_type_missing_decision(&in,0x1f00u,&candidate)?candidate+1u:0u;
}
