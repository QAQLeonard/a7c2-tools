#ifndef PC_NATIVE_RECORD_OWNER_H
#define PC_NATIVE_RECORD_OWNER_H
#include <stdint.h>
#include <string.h>
/* Caller independently qualifies the MPR symbol owner,AP relocation and
 * immutable PLT code. A cold-boot JUMP_SLOT may still name its own PLT0;
 * original RecordStill is allowed to resolve it naturally on the first call. */
static int pc_record_target_valid(uintptr_t actual,uintptr_t record,uintptr_t lazy,
        const void *live_plt,const void *source_plt){
    if(!actual||!record||!lazy)return 0;
    if(actual==record)return 1;
    return actual==lazy&&!memcmp(live_plt,source_plt,32);
}
#endif
