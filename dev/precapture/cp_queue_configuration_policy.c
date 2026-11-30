#include "cp_queue_configuration_policy.h"
/* alpha1 II ba5d52..ba5daa; C2 fields24/28/2c map to14/18/1c.
 * The busy comparison uses the incoming duration before any debug override.
 * F2/F3 override only when native F0 bit4 is set. */
int precapture_queue_configuration_policy(u32 *queue,u32 duration,u8 flags,u8 policy,u8 selection){
    if(queue[7])return queue[6]==duration?0:-16;
    queue[5]=0;queue[6]=duration;
    if(flags&0x10u){
        queue[5]=policy==1u?0u:1u;
        queue[6]=policy==1u?(u32)selection*10u:selection;
    }
    return 1;
}
