#include "cp_type_policy.h"
u32 precapture_type_missing_decision(const struct precapture_type_inputs *in,u32 *candidate){
    /* Original alpha1 II CP 379efa..379f32. The preceding primary and
     * secondary branches keep their original priority. Nonzero enable and
     * context have native truth semantics, not a new ==1 admission rule. */
    if(in->primary||in->secondary||!in->context||!in->enabled)return 0;
    *candidate=in->model_halfword?2u:1u;
    return 1;
}
