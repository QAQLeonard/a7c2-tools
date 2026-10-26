#include "precapture_module.h"
extern int precapture_native_menu_callback(u32,const u8 *,void (*)(u32,const u8 *));

/* These symbols are local/hidden and owned by this module's RW PT_LOAD.
 * No stale boot info,CP segment tail,heap slot or firmware BSS is overwritten.
 */
static struct {
    u32 lock,reserved;
    struct pc_session session;
    struct pc_writer writer;
} storage;
#define session storage.session

static int writer_result(int r) {
    if(r==-5&&session.active&&session.workflow.issued&&
       session.workflow.pending.kind==WF_SAVE) {
        const struct wf_action *a=&session.workflow.pending;
        struct wf_completion c={a->kind,a->generation,a->ticket,WF_UNKNOWN,
            a->lease,0,0,a->serial};
        precapture_session_complete(&session,&c);
    }
    return r;
}

static int dispatch(u32 op,const void *in,u32 n,void *out,u32 m) {
    switch(op) {
    case PC_MODULE_MENU_CALLBACK: {
        if(in||n||!out||m!=sizeof(struct pc_module_menu_callback))return -22;
        struct pc_module_menu_callback *p=out;
        p->abi=1;p->reserved=0;
        /* Native AP module is AArch64. ADR resolves inside this image at link
         * time and returns its relocated PC-relative address without a GOT
         * pointer or runtime relocation. Out-of-range layouts fail to link.
         */
        __UINTPTR_TYPE__ callback;
        __asm__("adr %0, precapture_native_menu_callback":"=r"(callback));
        p->code=callback;
        return 1;
    }
    case PC_MODULE_BEGIN: {
        if(!in||n!=sizeof(struct pc_module_begin)||out||m)return -22;
        const struct pc_module_begin *p=in;
        if(p->reserved)return -22;
        return precapture_session_begin(&session,p->generation,p->duration_ms,
            p->capacity,p->policy,p->limit,p->epoch,p->flag);
    }
    case PC_MODULE_MENU: {
        if(!in||n!=sizeof(struct pc_module_menu)||out||m)return -22;
        const struct pc_module_menu *p=in;
        return precapture_session_menu(&session,p->native_switch,p->native_time,p->native_trigger);
    }
    case PC_MODULE_NATIVE_MENU_EVENT: {
        if(!in||n!=sizeof(struct pc_module_native_menu_event)||out||m)return -22;
        const struct pc_module_native_menu_event *p=in;
        if(p->reserved)return -22;
        if(p->command!=0x6c)return -95;
        return precapture_session_native_menu_packet(&session,p->payload,sizeof(p->payload));
    }
    case PC_MODULE_BUTTONS:
        if(!in||n!=sizeof(struct pc_session_native_buttons)||out||m)return -22;
        return precapture_session_native_buttons(&session,in);
    case PC_MODULE_NEXT:
        if(in||n||!out||m!=sizeof(struct wf_action))return -22;
        return precapture_session_next(&session,out);
    case PC_MODULE_COMPLETE: {
        if(!in||n!=sizeof(struct wf_completion)||out||m)return -22;
        const struct wf_completion *c=in;
        if(c->kind==WF_SAVE&&c->outcome==WF_APPLIED) {
            int r=precapture_writer_check_completion(&storage.writer,c);
            if(r!=1)return r;
        }
        int r=precapture_session_complete(&session,c);
        if(c->kind==WF_SAVE) {
            if(c->outcome==WF_UNKNOWN&&r==-5&&storage.writer.magic)
                precapture_writer_check_completion(&storage.writer,c);
            if(r==1&&c->outcome==WF_APPLIED)
                return precapture_writer_commit(&storage.writer,c);
        }
        return r;
    }
    case PC_MODULE_FRAME: {
        if(!in||n!=sizeof(struct pc_module_frame)||!out||m!=0x6800)return -22;
        const struct pc_module_frame *p=in;
        return precapture_session_frame(&session,p->generation,p->serial,&p->frame,out);
    }
    case PC_MODULE_VIEW:
        if(in||n||!out||m!=sizeof(struct pc_session_view))return -22;
        return precapture_session_view(&session,out);
    case PC_MODULE_WRITER_RESERVE:
        if(!in||n!=0x150||out||m)return -22;
        if(!session.active||!session.workflow.issued||session.workflow.phase==WF_UNCERTAIN)return -16;
        return precapture_writer_reserve(&storage.writer,&session.workflow.pending,in,n);
    case PC_MODULE_WRITER_BIND:
        if(!in||n!=sizeof(struct pc_writer_binding)||out||m)return -22;
        return writer_result(precapture_writer_bind(&storage.writer,in));
    case PC_MODULE_WRITER_NOTIFY:
        if(!in||n!=88||out||m)return -22;
        return writer_result(precapture_writer_notify(&storage.writer,in,n));
    case PC_MODULE_WRITER_VIEW:
        if(in||n||!out||m!=sizeof(struct pc_writer_view))return -22;
        return precapture_writer_view(&storage.writer,out);
    default:return -95;
    }
}
int precapture_module_call(u32 abi,u32 op,const void *in,u32 n,void *out,u32 m) {
    if(abi!=PC_MODULE_ABI)return -95;
    typedef __UINTPTR_TYPE__ ptr;
    ptr own=(ptr)&storage;
    if(n) {
        ptr p=(ptr)in;
        if(!in||p+n<=p||(p<own+sizeof(storage)&&own<p+n))return -22;
    }
    if(m) {
        ptr p=(ptr)out;
        if(!out||p+m<=p||(p<own+sizeof(storage)&&own<p+m))return -22;
    }
    u32 expected=0;
    if(!__atomic_compare_exchange_n(&storage.lock,&expected,1,0,
        __ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return -16;
    int result=dispatch(op,in,n,out,m);
    __atomic_store_n(&storage.lock,0,__ATOMIC_RELEASE);
    return result;
}
