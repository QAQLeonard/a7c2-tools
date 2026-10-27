#ifndef PC_NATIVE_BOOTSTRAP_H
#define PC_NATIVE_BOOTSTRAP_H
#include "native_ap_binding.h"
/* Tagged by operation. Menu operations share the trace payload space. */
struct pc_sdk_report {
    unsigned char magic[8];uint32_t abi,operation;uint64_t nonce;
    int32_t status;uint32_t called;struct pc_binding_report binding;
    union {
        struct {struct pc_trace_view trace;struct pc_trace_record records[PC_TRACE_CAPACITY];};
        struct pc_menu_entry_report menu;
    };
};
_Static_assert(sizeof(struct pc_sdk_report)==8344,"fixed SDK report ABI4");
#endif
