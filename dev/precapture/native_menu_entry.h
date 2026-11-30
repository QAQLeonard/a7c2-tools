#ifndef PC_NATIVE_MENU_ENTRY_H
#define PC_NATIVE_MENU_ENTRY_H
#include "cp_control_state.h"
#define PC_MY_MENU_CELLS 42u
#define PC_MY_MENU_EMPTY 0xb81u
#define PC_MENU_SWITCH_INDEX 0x118u
#define PC_MENU_TIME_INDEX 0x119u
#define PC_MENU_TRIGGER_INDEX 0x11au
enum pc_menu_phase {PC_MENU_IDLE,PC_MENU_READING,PC_MENU_SNAPSHOT,PC_MENU_ADDING,
    PC_MENU_INSTALLED,PC_MENU_REMOVING,PC_MENU_REMOVED,PC_MENU_REVIEW};
struct pc_menu_entry_report {u32 abi,phase;int status;u32 operation;unsigned long long nonce;
    u32 attempts,owned_mask,committed_mask,reserved,slots[3],desired[3];
    u32 before[PC_MY_MENU_CELLS],after[PC_MY_MENU_CELLS];};
_Static_assert(sizeof(struct pc_menu_entry_report)==400,"native My Menu report ABI");
struct pc_menu_entry_api {
    u32 (*get)(void *,int,int);
    void (*set)(void *,int,int,u32);
    u32 (*map)(u32);
    void *receiver;
};
int pc_menu_snapshot(struct pc_menu_entry_report *,const struct pc_menu_entry_api *,unsigned long long);
int pc_menu_install(struct pc_menu_entry_report *,const struct pc_menu_entry_api *,const u32 *,unsigned long long);
int pc_menu_restore(struct pc_menu_entry_report *,const struct pc_menu_entry_api *,unsigned long long);
#endif
