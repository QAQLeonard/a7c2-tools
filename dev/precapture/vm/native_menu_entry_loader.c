#include "../native_menu_entry.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static u32 cells[42],calls,bad;
static void check(int yes,const char *why){if(!yes){printf("MYMENU_FAIL %s\n",why);fflush(stdout);exit(1);}}
static u32 get(void *unused,int group,int slot){(void)unused;check(group>=0&&group<6&&slot>=0&&slot<7,"native array bounds");return cells[group*7+slot];}
static void set(void *unused,int group,int slot,u32 value){(void)unused;calls++;if(bad==1)return;cells[group*7+slot]=value;if(bad==2)cells[41]=33;}
static u32 map(u32 item){if(item==925||item==926)return 0x118;if(item>=927&&item<=946)return 0x119;if(item>=947&&item<=949)return 0x11a;return 0xffffffffu;}
static const struct pc_menu_entry_api api={get,set,map,0};
static const u32 ids[]={926,941,949};
static void reset(void){for(u32 i=0;i<42;i++)cells[i]=PC_MY_MENU_EMPTY;calls=bad=0;}
int main(void){
 struct pc_menu_entry_report r={0};reset();cells[0]=12;cells[2]=31;
 check(pc_menu_install(&r,&api,ids,7)==1&&r.owned_mask==7&&r.committed_mask==7&&calls==3,"append three native settings");
 check(cells[0]==12&&cells[2]==31&&cells[r.slots[0]]==926&&cells[r.slots[1]]==941&&cells[r.slots[2]]==949,"existing entries stay in position");
 cells[40]=99;check(pc_menu_restore(&r,&api,7)==1&&cells[40]==99&&cells[0]==12&&cells[2]==31,"restore only owned cells and preserve later unrelated changes");
 reset();memset(&r,0,sizeof(r));cells[0]=925;
 check(pc_menu_install(&r,&api,ids,8)==1&&r.owned_mask==6&&calls==2,"equivalent native parameter already registered");
 check(pc_menu_restore(&r,&api,8)==1&&cells[0]==925,"never remove a preexisting equivalent entry");
 reset();memset(&r,0,sizeof(r));for(u32 i=0;i<42;i++)cells[i]=12;
 check(pc_menu_install(&r,&api,ids,9)==-28&&!calls&&!r.attempts,"full menu refuses without overwrite");
 reset();memset(&r,0,sizeof(r));bad=1;
 check(pc_menu_install(&r,&api,ids,10)==-5&&calls==1&&r.attempts==1&&r.phase==PC_MENU_REVIEW,"unknown setter is not retried");
 check(pc_menu_restore(&r,&api,10)==-16&&calls==1,"no automatic inverse after unknown");
 reset();memset(&r,0,sizeof(r));bad=2;
 check(pc_menu_install(&r,&api,ids,11)==-5&&cells[41]==33&&r.phase==PC_MENU_REVIEW,"postcondition catches other-cell change without rewriting it");
 reset();memset(&r,0,sizeof(r));check(pc_menu_install(&r,&api,ids,12)==1,"conflict setup");
 cells[r.slots[1]]=33;u32 before_calls=calls;
 check(pc_menu_restore(&r,&api,12)==-116&&calls==before_calls&&cells[r.slots[1]]==33,"later user edit blocks conflicting inverse");
 reset();memset(&r,0,sizeof(r));u32 wrong[]={0x118,941,949};
 check(pc_menu_install(&r,&api,wrong,13)==-95&&!calls,"menu IDs cannot masquerade as menu-item IDs");
 puts("NATIVE_MY_MENU_PASS three_entries=1 existing_preserved=1 equivalent_reused=1 full_refused=1 unknown_retained=1 inverse_conflict=1");
 puts("NATIVE_MY_MENU_SCOPE explicit_callbacks_no_original_setter_or_camera_persistence");return 0;
}
