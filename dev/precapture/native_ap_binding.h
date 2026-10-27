#ifndef PRECAPTURE_NATIVE_AP_BINDING_H
#define PRECAPTURE_NATIVE_AP_BINDING_H
#include <stdint.h>
#include "native_trace.h"
#include "native_menu_entry.h"
#define PC_BIND_API __attribute__((visibility("default")))
enum pc_binding_phase {PC_BIND_IDLE,PC_BIND_BOUND,PC_BIND_REVIEW,PC_BIND_PREPARING,
    PC_BIND_PREPARED,PC_BIND_CONFIRMING,PC_BIND_ARMED,PC_BIND_ATTACHING};
struct pc_binding_report {uint32_t abi,phase,finish_hooked,menu_published;int32_t status;uint32_t worker_stage;
    uint64_t nonce;uint32_t old_switch,current_switch,worker_started,reserved;};
_Static_assert(sizeof(struct pc_binding_report)==48,"resident binding report ABI");
/* Does not enable capture,initialize a synthetic baseline or write firmware.
 * Hooks forward permanently until process exit. No hot replacement/dlclose.
 */
PC_BIND_API int precapture_binding_attach(const char *core_path,uint64_t nonce,struct pc_binding_report *);
PC_BIND_API uint64_t precapture_binding_profile(void);
PC_BIND_API int precapture_binding_query(struct pc_binding_report *);
PC_BIND_API int precapture_binding_trace(struct pc_trace_view *,struct pc_trace_record *,uint32_t capacity);
/*0=read-only snapshot,1=add three settings to free My Menu cells,
 *2=restore only owned cells,3=query the retained report. Native work is async. */
PC_BIND_API int precapture_binding_menu(uint64_t nonce,uint32_t operation,struct pc_menu_entry_report *);
/* These return after spawning a retained worker,NOT after native confirmation.
 * Host prerequisites:PREPARE follows fresh code publication proof;CONFIRM
 * follows fresh runtime-header proof. No loader constructor may join/wait.
 */
PC_BIND_API int precapture_binding_prepare(uint64_t nonce,struct pc_binding_report *);
PC_BIND_API int precapture_binding_confirm(uint64_t nonce,struct pc_binding_report *);
#ifdef PC_BIND_TEST_PORTS
PC_BIND_API int precapture_binding_attach_test(const char *,uint64_t,void (**)(void *),void (*)(void *),struct pc_binding_report *);
struct pc_binding_test_pipeline {void *menu_slot;uint64_t sender,get_switch,set_switch;uint32_t slot_is_RX,reserved;
    void *record_slot;uint64_t record_original;};
PC_BIND_API int precapture_binding_pipeline_test(const struct pc_binding_test_pipeline *);
PC_BIND_API int precapture_binding_menu_test(const struct pc_menu_entry_api *,uint64_t get_time,uint64_t get_trigger);
#endif
#endif
