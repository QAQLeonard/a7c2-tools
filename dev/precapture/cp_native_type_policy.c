#include "cp_type_policy.h"
typedef __UINTPTR_TYPE__ P;
/* C2 8cab60/6c and alpha1 II 938dca/d6 access the corresponding sticky
 * byte. Their native consumers were executed with both clear states.
 * The feature caller supplies its recovered A1II native enable profile;
 * this does not rewrite C2's global model property. Model halfword mapping
 * follows the original donor function, before C2's native debug/profile tail.
 * The native thunk now supplies this before the original C2 profile/debug
 * tail. The candidate has not been installed on camera. */
u32 precapture_native_type_missing_decision(const struct precapture_native_type_inputs *in,u32 model_halfword,u32 *candidate){
    struct precapture_type_inputs raw={in->primary,in->secondary,in->context,in->enabled,
        model_halfword};
    u32 clear=precapture_type_missing_decision(&raw,candidate);
    if(clear)*(volatile unsigned char*)(P)0x1ad46c1u=0;
    return clear;
}
