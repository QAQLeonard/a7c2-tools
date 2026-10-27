/* Process-lifetime shared module. No constructor,firmware hooks or device IO.
 * The AP binding must pin ONE loaded instance until process exit. Never dlclose
 * while any hook/callback can enter it;OFF does not imply callbacks are gone.
 * BSS is supplied by the ELF loader,not an assumed unused camera RAM address.
 */
#ifndef PRECAPTURE_MODULE_H
#define PRECAPTURE_MODULE_H
#include "precapture_session.h"
#include "writer_receipt.h"
#define PC_MODULE_ABI 1u
enum pc_module_op {PC_MODULE_BEGIN=1,PC_MODULE_MENU,PC_MODULE_BUTTONS,
    PC_MODULE_NEXT,PC_MODULE_COMPLETE,PC_MODULE_FRAME,PC_MODULE_VIEW,
    PC_MODULE_WRITER_RESERVE,PC_MODULE_WRITER_BIND,PC_MODULE_WRITER_NOTIFY,
    PC_MODULE_WRITER_VIEW,PC_MODULE_NATIVE_MENU_EVENT,PC_MODULE_MENU_CALLBACK,
    PC_MODULE_MENU_PUMP,PC_MODULE_MENU_QUEUE_VIEW,PC_MODULE_WRITER_RESERVE_NATIVE,
    PC_MODULE_RECORD_CALLBACK,PC_MODULE_FINISH_BIND,PC_MODULE_FINISH_CALLBACK,
    PC_MODULE_FINISH_PUMP,PC_MODULE_FINISH_QUEUE_VIEW,PC_MODULE_NATIVE_PREPARE,
    PC_MODULE_NATIVE_CONFIRM,PC_MODULE_NATIVE_VIEW,PC_MODULE_NATIVE_TERMINAL,PC_MODULE_NATIVE_PHASE_FAST};
/* Qualified loader input;these are process-local addresses,never wire fields. */
#define PC_FINISH_SOURCE_TAG 0x2010100cu
struct pc_module_finish_binding {wf_tick original,nonce;u32 source_tag,reserved;};
struct pc_module_finish_view {u32 ready,enqueue,dequeue,fault,bound,reserved;};
_Static_assert(sizeof(struct pc_module_finish_binding)==24,"finish binding ABI");
_Static_assert(sizeof(struct pc_module_finish_view)==24,"finish journal view ABI");
struct pc_module_begin {u32 generation,duration_ms,capacity,policy,limit,epoch,flag,reserved;};
struct pc_module_menu {u32 native_switch,native_time,native_trigger;};
struct pc_module_native_menu_event {u32 command,reserved;u8 payload[8];};
_Static_assert(sizeof(struct pc_module_native_menu_event)==16,"native menu event ABI");
/* Fixed-width descriptor returned to the loader. code is the ACTUAL relocated
 * callback address in this loaded instance;keep NODELETE and hook lifetime.
 * Callback ABI:int(u32 command,const u8 *payload,void(*original)(u32,const u8*)).
 * It preserves original delivery;1 means queued,not configuration applied.
 * Main-lock contention retains the copied event. PUMP returns-11 while an
 * earlier original call has not returned,-16 during deferred config/drain.
 */
struct pc_module_menu_callback {u32 abi,reserved;wf_tick code;};
_Static_assert(sizeof(struct pc_module_menu_callback)==16,"menu callback descriptor ABI");
/* Native retained-frame submission backend,not a replacement for all normal
 * RecordStill calls. int(request,out,original,result). A refusal before native
 * entry has attempted0;once attempted1,retain the transaction and never retry.
 * api_status is the actual original result;observe_status is independent.
 */
struct pc_module_record_result {u32 attempted;int api_status,observe_status;u32 reserved;};
_Static_assert(sizeof(struct pc_module_record_result)==16,"native submit result ABI");
struct pc_module_frame {u32 generation,serial;struct wf_frame frame;};
/* Synchronous serialized entry,with no wait for the serialization lock.
 * Native pipeline operations may block in the qualified original sender;
 * native ingress only queues them for the retained worker.
 * -16 on contention:caller retains
 * the event/reference and must preserve ordering. This is NOT an ISR queue.
 * For FRAME,output is the full native metadata input of exactly0x6800 bytes;
 * no pointer or reference is retained unless the controller returns1.
 * Inputs/outputs must remain valid for the call;caller supplies real native
 * baseline,frame references,clock normalization and matched completions.
 * WRITER_RESERVE consumes the original0x150-byte MPR input snapshot before
 * RecordStill;BIND observes pc_writer_binding after it returns. NOTIFY observes
 * its original88-byte event without replacing/calling the installed delegate.
 * WRITER_RESERVE_NATIVE checks the selected RawInfo120 resource key against
 * the pending held handle;untyped reservation cannot complete a native save.
 * Actual retained ownership,epoch and installed source/hook lifetime still
 * belong to the native binding and require physical qualification.
 */
__attribute__((visibility("default")))
int precapture_module_call(u32 abi,u32 op,const void *input,u32 input_bytes,
    void *output,u32 output_bytes);
#endif
