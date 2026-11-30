/* alpha1 II per-frame display lifetime, using C2 native services.
 * Distinct from whole-sequence count1007/precap1020 notification.
 * The missing parent byte uses existing final-delegate metadata. */
#include "cp_parameter_bindings.h"
typedef __UINTPTR_TYPE__ P;
extern struct pc_parameter_bindings *precapture_feature_parameters(void);
static u32 word(const void *p,u32 offset){return *(const u32*)((const u8*)p+offset);}
static void *parent_of(const void *frame){return (void*)(P)word(frame,0x5aa0);}
static void display_finish(void){
    void *(*device)(void)=(void*)(P)0x6e4ffbu;
    void *object=device();
    void (*finish)(void*)=(void*)(P)*(const u32*)(P)(word(object,0)+0x1cu);
    finish(object);
}
/* A1 4E2C80/4E30CA marks the parent after the actual vtable+18 call,
 * including nonzero results. Reserve metadata first: allocation failure
 * must not lose a newly acquired display resource. */
int pc_native_display_acquire(void *device,const void *frame){
    struct pc_parameter_bindings *s=precapture_feature_parameters();
    u32 owned=pc_parameter_header_enabled(s,(const u8*)frame+0x20);
    void *parent=0;
    if(owned){
        parent=parent_of(frame);
        int status=parent?pc_parameter_bind_display(s,parent):-22;
        if(status){
            void (*error)(const void*,u32)=(void*)(P)0xb19b83u;
            error(frame,1u);return status;
        }
    }
    int (*acquire)(void*)=(void*)(P)*(const u32*)(P)(word(device,0)+0x18u);
    int status=acquire(device);
    if(owned)pc_parameter_display_store(s,parent,1u);
    return status;
}
/* A1 4E0AA0,4E0E96,BAC158,BA9EEA: native display completion, then clear.
 * This never takes or returns an image reference or RAW resource. */
void pc_native_display_cleanup(const void *frame){
    struct pc_parameter_bindings *s=precapture_feature_parameters();
    void *parent=parent_of(frame);
    if(parent&&pc_parameter_display_pending(s,parent)){
        display_finish();
        pc_parameter_display_store(s,parent,0u);
    }
}
/* A1 BA9ECE..BA9F16. Non-admitted C2 frames retain their original call.
 * A frame admitted before OFF keeps its own decision through cleanup.
 * The adapter always resumes ORIGINAL capture-job packing. */
void pc_native_display_complete(u32 holder){
    const void *frame=(const void*)(P)*(const u32*)(P)holder;
    if(!pc_parameter_header_enabled(precapture_feature_parameters(),(const u8*)frame+0x20)){
        display_finish();return;
    }
    if(word(frame,0xbb4)==4u&&word(frame,0x66e8)!=2u){
        pc_native_display_cleanup(frame);
        int (*notify)(u32,u32,u32)=(void*)(P)0x4b0d21u;
        notify(holder,0x1000u,1u);
    }
}
