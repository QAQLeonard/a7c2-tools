/* Native AP command6c sender-call bridge. Not an installed firmware hook.
 * The loader obtains this code address through PC_MODULE_MENU_CALLBACK and
 * supplies the independently qualified ORIGINAL sender as the third argument.
 * The original two-argument sender always receives its original arguments.
 * Observer status is separate;the owner must retain/reconcile refused events.
 */
#include "precapture_module.h"

int precapture_native_menu_callback(u32 command,const u8 *payload,
    void (*original)(u32,const u8 *)) {
    if(!original)return -22;
    struct pc_module_native_menu_event event;
    int observe=command==0x6c&&payload;
    if(observe) {
        event.command=command;event.reserved=0;
        for(u32 i=0;i<8;i++)event.payload[i]=payload[i];
    }
    original(command,payload);
    if(command!=0x6c)return 0;
    if(!observe)return -22;
    return precapture_module_call(PC_MODULE_ABI,PC_MODULE_NATIVE_MENU_EVENT,
        &event,sizeof(event),0,0);
}
