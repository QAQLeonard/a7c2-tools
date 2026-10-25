/* Uninstalled,one-use selector observation. No RAW ownership operations. */
#ifndef PRECAPTURE_RAW_INGRESS_H
#define PRECAPTURE_RAW_INGRESS_H
#include "cp_control_state.h"
#define PC_INGRESS_MAGIC 0x32545250u
enum pc_ingress_phase { PC_INGRESS_OFF,PC_INGRESS_ARMED,PC_INGRESS_SEEN=3 };
struct pc_ingress_state { u32 magic,phase,nonce,selector,call_word,reserved; };
_Static_assert(sizeof(struct pc_ingress_state)==24,"selector journal ABI");
/* Explicit arm preparation reads one fixed mapped CP call instruction. */
void precapture_ingress_prepare(void);
/* Called after the original selector;default OFF and repeated calls are inert. */
void precapture_ingress_record(u32 selector);
#endif
