/* Actual mpr gp_evtStillWriteFinishedFunc ABI:void(void *88-byte event).
 * The companion loader qualifies and atomically chains the original slot.
 * No AP delegate object is replaced. Original delivery always runs exactly
 * once;the journal publishes only AFTER that original handler returns.
 */
#include "precapture_module.h"
#include "receipt_event_queue.h"
extern int precapture_module_async_ingress(void);
void precapture_native_finish_callback(void *payload) {
    void (*original)(void *)=(void *)precapture_module_finish_original();
    if(!original)return; /* Descriptor is unavailable until fully bound. */
    u32 ticket=0;
    int r=payload?precapture_module_finish_reserve(payload,&ticket):-22;
    original(payload);
    if(r==1&&precapture_module_finish_publish(ticket)==1&&!precapture_module_async_ingress())
        precapture_module_call(PC_MODULE_ABI,PC_MODULE_FINISH_PUMP,0,0,0,0);
}
