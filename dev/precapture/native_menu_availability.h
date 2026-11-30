/* Additional controller availability. Callers must also retain the native
 * prohibition provider: this phase policy cannot replace camera exclusions.
 * This policy never sends a command or acknowledges capture completion. */
#ifndef PC_NATIVE_MENU_AVAILABILITY_H
#define PC_NATIVE_MENU_AVAILABILITY_H
#include "native_pipeline_driver.h"
enum pc_menu_availability_kind { PC_UI_ENTRY, PC_UI_OFF, PC_UI_ON };
static inline unsigned pc_menu_availability_prohibited(unsigned phase,unsigned kind) {
    if(kind>PC_UI_ON)return 1;
    if(phase==PC_NATIVE_OFF||phase==PC_NATIVE_ON)return 0;
    if((phase==PC_NATIVE_STARTING||phase==PC_NATIVE_DRAINING)&&kind!=PC_UI_ON)return 0;
    return 1;
}
#endif
