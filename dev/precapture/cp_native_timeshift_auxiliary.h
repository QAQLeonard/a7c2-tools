#ifndef PC_NATIVE_TIMESHIFT_AUXILIARY_H
#define PC_NATIVE_TIMESHIFT_AUXILIARY_H
#include "cp_parameter_bindings.h"
/* Source-bound adapters for C2 b19c02 and b0c506. The caller propagates
 * allocation/missing-owner status; neither function invents completion.
 * Store returns1 when the later calculation crosses the native category
 * boundary: caller must queue the original mode-transition request. */
int pc_timeshift_store_auxiliary(struct pc_parameter_bindings *,void *,u32);
int pc_timeshift_construct_auxiliary(struct pc_parameter_bindings *,void *,u32 *);
int pc_timeshift_publish_auxiliary(struct pc_parameter_bindings *,void *,u32);
/* Wait body only; the native sequence adapter owns phase annotation. */
int pc_timeshift_special_wait(void *);
#endif
