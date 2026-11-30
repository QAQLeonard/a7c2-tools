/* Native AP command6c sender-call bridge. Not an installed firmware hook.
 * The loader obtains this code address through PC_MODULE_MENU_CALLBACK and
 * supplies the independently qualified ORIGINAL sender as the third argument.
 * The original two-argument sender always receives its original arguments.
 * Observer status is separate;queued acceptance never claims application.
 */
#include "precapture_module.h"
#include "menu_event_queue.h"
extern int precapture_module_async_ingress(void);

int precapture_native_menu_callback(u32 command,const u8 *payload,
    void (*original)(u32,const u8 *)) {
    if(!original)return -22;
    u32 ticket=0;
    int observe=command==0x6c&&payload;
    int reserved=observe?precapture_module_menu_reserve(payload,&ticket):-22;
    original(command,payload);
    if(command!=0x6c)return 0;
    if(!observe)return -22;
    if(reserved!=1)return reserved;
    int r=precapture_module_menu_publish(ticket);
    if(r<0)return r;
#ifdef PRECAPTURE_ASYNC_ONLY
    return 1;
#else
    if(precapture_module_async_ingress())return 1;
    r=precapture_module_call(PC_MODULE_ABI,PC_MODULE_MENU_PUMP,0,0,0,0);
    /* Contention leaves the published event in loader-owned storage. The
     * next serialized action pumps it;the original void callsite may ignore
     * this return without dropping the event. Reentry cannot pass its parent.
     */
    return r==-16||r==-11||r==0?1:r;
#endif
}
