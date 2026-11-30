/* Adds actual native setting items to free My Menu cells. It does not
 * replace a shooting menu,change a custom key,or reset existing entries. */
#include "native_menu_entry.h"
/* My Menu stores logical menu indices. Native map(index) returns the
 * registered descriptor ID,not the enum-value row IDs925..949. */
static const u32 target_menu[3]={0x119,0x11a,0x11b};
static int fail(struct pc_menu_entry_report *r,int error){r->phase=PC_MENU_REVIEW;r->status=error;return error;}
static int read_all(const struct pc_menu_entry_api *a,u32 *out){
    if(!a||!a->get||!a->map)return -22;
    for(u32 i=0;i<PC_MY_MENU_CELLS;i++){
        out[i]=a->get(a->receiver,i/7,i%7);
        if(out[i]>PC_MY_MENU_EMPTY)return -84;
    }return 1;
}
int pc_menu_snapshot(struct pc_menu_entry_report *r,const struct pc_menu_entry_api *a,unsigned long long nonce){
    if(!r||!nonce)return -22;
    if(r->phase!=PC_MENU_IDLE&&r->phase!=PC_MENU_READING)return -16;
    r->abi=1;r->nonce=nonce;r->operation=0;r->phase=PC_MENU_READING;
    int status=read_all(a,r->before);if(status!=1)return fail(r,status);
    for(u32 i=0;i<PC_MY_MENU_CELLS;i++)r->after[i]=r->before[i];
    r->phase=PC_MENU_SNAPSHOT;r->status=0;return 1;
}
int pc_menu_install(struct pc_menu_entry_report *r,const struct pc_menu_entry_api *a,const u32 *desired,unsigned long long nonce){
    if(!r||!a||!a->get||!a->set||!a->map||!desired||!nonce)return -22;
    if(r->phase!=PC_MENU_IDLE&&r->phase!=PC_MENU_ADDING)return -16;
    r->abi=1;r->nonce=nonce;r->operation=1;r->phase=PC_MENU_ADDING;
    for(u32 k=0;k<3;k++){
        if(desired[k]>=PC_MY_MENU_EMPTY||a->map(desired[k])!=target_menu[k])return fail(r,-95);
        r->desired[k]=desired[k];r->slots[k]=0xffffffffu;
    }
    int status=read_all(a,r->before);if(status!=1)return fail(r,status);
    for(u32 i=0;i<PC_MY_MENU_CELLS;i++)r->after[i]=r->before[i];
    for(u32 k=0;k<3;k++)for(u32 i=0;i<PC_MY_MENU_CELLS;i++)
        if(r->before[i]!=PC_MY_MENU_EMPTY&&a->map(r->before[i])==target_menu[k]){r->slots[k]=i;break;}
    for(u32 k=0;k<3;k++)if(r->slots[k]==0xffffffffu){
        for(u32 i=0;i<PC_MY_MENU_CELLS;i++)if(r->after[i]==PC_MY_MENU_EMPTY){
            r->slots[k]=i;r->after[i]=desired[k];r->owned_mask|=1u<<k;break;
        }
        if(r->slots[k]==0xffffffffu)return fail(r,-28);
    }
    u32 current[PC_MY_MENU_CELLS];status=read_all(a,current);if(status!=1)return fail(r,status);
    for(u32 i=0;i<PC_MY_MENU_CELLS;i++)if(current[i]!=r->before[i])return fail(r,-116);
    for(u32 k=0;k<3;k++)if(r->owned_mask&(1u<<k)){
        u32 cell=r->slots[k];
        if(a->get(a->receiver,cell/7,cell%7)!=PC_MY_MENU_EMPTY)return fail(r,-116);
        r->attempts++;a->set(a->receiver,cell/7,cell%7,desired[k]);
        if(a->get(a->receiver,cell/7,cell%7)!=desired[k])return fail(r,-5);
        r->committed_mask|=1u<<k;
    }
    status=read_all(a,current);if(status!=1)return fail(r,status);
    for(u32 i=0;i<PC_MY_MENU_CELLS;i++)if(current[i]!=r->after[i])return fail(r,-5);
    r->phase=PC_MENU_INSTALLED;r->status=0;return 1;
}
int pc_menu_restore(struct pc_menu_entry_report *r,const struct pc_menu_entry_api *a,unsigned long long nonce){
    if(!r||!a||!a->set||!nonce||r->nonce!=nonce)return -22;
    if(r->phase!=PC_MENU_INSTALLED&&r->phase!=PC_MENU_REMOVING)return -16;
    r->operation=2;r->phase=PC_MENU_REMOVING;
    u32 current[PC_MY_MENU_CELLS];int status=read_all(a,current);if(status!=1)return fail(r,status);
    for(u32 k=0;k<3;k++)if(r->owned_mask&(1u<<k)){
        u32 cell=r->slots[k];
        if(cell>=PC_MY_MENU_CELLS||current[cell]==PC_MY_MENU_EMPTY||a->map(current[cell])!=target_menu[k])return fail(r,-116);
    }
    for(u32 k=0;k<3;k++)if(r->owned_mask&(1u<<k)){
        u32 cell=r->slots[k];
        r->attempts++;a->set(a->receiver,cell/7,cell%7,r->before[cell]);
        if(a->get(a->receiver,cell/7,cell%7)!=r->before[cell])return fail(r,-5);
        current[cell]=r->before[cell];r->committed_mask&=~(1u<<k);
    }
    status=read_all(a,r->after);if(status!=1)return fail(r,status);
    for(u32 i=0;i<PC_MY_MENU_CELLS;i++)if(current[i]!=r->after[i])return fail(r,-5);
    r->phase=PC_MENU_REMOVED;r->status=0;return 1;
}
