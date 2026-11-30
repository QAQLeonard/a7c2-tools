#include "precapture_module.h"
#include "menu_event_queue.h"
#include "receipt_event_queue.h"
#include "native_pipeline_driver.h"
extern int precapture_native_menu_callback(u32,const u8 *,void (*)(u32,const u8 *));
extern int precapture_native_record_callback(const u8 *,u8 *,int (*)(const u8 *,u8 *),
    struct pc_module_record_result *);
extern void precapture_native_finish_callback(void *);

/* These symbols are local/hidden and owned by this module's RW PT_LOAD.
 * No stale boot info,CP segment tail,heap slot or firmware BSS is overwritten.
 */
static struct {
    u32 lock,reserved;
    struct pc_session session;
    struct pc_writer writer;
    struct pc_menu_queue menus;
    struct pc_receipt_queue receipts;
    struct {wf_tick original,nonce;u32 ready,source_tag;} finish;
    struct pc_native_driver driver;
} storage;
/* Published before native menu admission. Callbacks only enqueue; the retained
 * companion worker owns blocking native IPC and subsequent queue progress. */
int precapture_module_async_ingress(void) {
    return __atomic_load_n(&storage.reserved,__ATOMIC_ACQUIRE)==1;
}
_Static_assert(sizeof(storage)==7304,"module owned storage ABI");
#define session storage.session
__UINTPTR_TYPE__ precapture_module_finish_original(void) {
    if(__atomic_load_n(&storage.finish.ready,__ATOMIC_ACQUIRE)!=1)return 0;
    return (__UINTPTR_TYPE__)storage.finish.original;
}
int precapture_module_finish_reserve(const u8 *p,u32 *ticket) {
    return pc_receipt_queue_reserve(&storage.receipts,p,ticket);
}
int precapture_module_finish_publish(u32 ticket) {
    return pc_receipt_queue_publish(&storage.receipts,ticket);
}

int precapture_module_menu_reserve(const u8 *p,u32 *ticket) {
    return pc_menu_queue_reserve(&storage.menus,p,ticket);
}
int precapture_module_menu_publish(u32 ticket) {
    return pc_menu_queue_publish(&storage.menus,ticket);
}
static int pump_menus(void) {
    u8 payload[8];
    for(u32 i=0;i<PC_MENU_CAPACITY;i++) {
        int r=pc_menu_queue_peek(&storage.menus,payload);
        if(r<=0) {
            if(!r&&__atomic_load_n(&storage.menus.enqueue,__ATOMIC_ACQUIRE)!=
                       __atomic_load_n(&storage.menus.dequeue,__ATOMIC_ACQUIRE))return -11;
            return r;
        }
        r=storage.driver.magic?pc_native_menu(&storage.driver,payload,8):
            precapture_session_native_menu_packet(&session,payload,8);
        if(r==-16) {
            if(storage.driver.magic)return r;
            /* A changed setting waits for release/drain;OFF must not be
             * trapped behind that setting. Keep the front event until idle.
             */
            int off=precapture_session_switch(&session,0);
            return off<0?off:-16;
        }
        if(r==-5)return r; /* Existing UNKNOWN is never reset or bypassed. */
        if(r<0)return pc_menu_queue_fault(&storage.menus,5);
        pc_menu_queue_pop(&storage.menus);
    }
    return 0;
}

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
static int pump_receipts(void) {
    /* In native-driver mode this queue observes original file completions;
     * it does not own a software writer transaction. Preserve a failed
     * journal for inspection without blocking independent menu control. */
    if(storage.driver.magic&&!storage.writer.magic&&
       __atomic_load_n(&storage.receipts.fault,__ATOMIC_ACQUIRE))return 0;
    u8 packet[88];
    for(u32 i=0;i<PC_RECEIPT_CAPACITY;i++) {
        int r=pc_receipt_queue_peek(&storage.receipts,packet);
        if(r<=0) {
            if(!r&&__atomic_load_n(&storage.receipts.enqueue,__ATOMIC_ACQUIRE)!=
                __atomic_load_n(&storage.receipts.dequeue,__ATOMIC_ACQUIRE))return -11;
            return r;
        }
        /* Ordinary camera events still forward and do not create a session. */
        r=storage.writer.magic?writer_result(precapture_writer_notify_event(&storage.writer,
            PC_WRITER_FINISHED_EVENT,packet,88)):0;
        if(r==-5)return r;
        if(r<0)return pc_receipt_queue_fault(&storage.receipts,5);
        pc_receipt_queue_pop(&storage.receipts);
    }
    return 0;
}

static int dispatch(u32 op,const void *in,u32 n,void *out,u32 m) {
    if(op==PC_MODULE_NATIVE_TERMINAL){
        if(!in||n!=sizeof(struct pc_native_terminal)||out||m)return -22;
        if(__atomic_load_n(&storage.menus.fault,__ATOMIC_ACQUIRE)||
           (__atomic_load_n(&storage.receipts.fault,__ATOMIC_ACQUIRE)&&
            !(storage.driver.magic&&!storage.writer.magic)))return -5;
        return pc_native_terminal(&storage.driver,in);
    }
    if(op==PC_MODULE_NATIVE_VIEW) {
        if(in||n||!out||m!=sizeof(struct pc_native_view))return -22;
        return pc_native_view(&storage.driver,out);
    }
    if(op==PC_MODULE_FINISH_BIND) {
        if(!in||n!=sizeof(struct pc_module_finish_binding)||out||m)return -22;
        const struct pc_module_finish_binding *p=in;
        if(!p->original||(p->original&3)||!p->nonce||p->reserved||p->source_tag!=PC_FINISH_SOURCE_TAG)return -22;
        if(storage.finish.ready)return storage.finish.original==p->original&&
            storage.finish.nonce==p->nonce&&storage.finish.source_tag==p->source_tag?1:-16;
        int r=pc_receipt_queue_begin(&storage.receipts);if(r!=1)return r;
        storage.finish.original=p->original;storage.finish.nonce=p->nonce;storage.finish.source_tag=p->source_tag;
        __atomic_store_n(&storage.finish.ready,1,__ATOMIC_RELEASE);return 1;
    }
    if(op==PC_MODULE_FINISH_CALLBACK) {
        if(in||n||!out||m!=sizeof(struct pc_module_menu_callback))return -22;
        if(!storage.finish.ready)return -16;
        struct pc_module_menu_callback *p=out;p->abi=1;p->reserved=0;
        __UINTPTR_TYPE__ callback;
        __asm__("adr %0, precapture_native_finish_callback":"=r"(callback));
        p->code=callback;return 1;
    }
    if(op==PC_MODULE_FINISH_QUEUE_VIEW) {
        if(in||n||!out||m!=sizeof(struct pc_module_finish_view))return -22;
        struct pc_module_finish_view *v=out;
        v->ready=__atomic_load_n(&storage.receipts.ready,__ATOMIC_ACQUIRE);
        v->enqueue=__atomic_load_n(&storage.receipts.enqueue,__ATOMIC_ACQUIRE);
        v->dequeue=__atomic_load_n(&storage.receipts.dequeue,__ATOMIC_ACQUIRE);
        v->fault=__atomic_load_n(&storage.receipts.fault,__ATOMIC_ACQUIRE);
        v->bound=storage.finish.ready;v->reserved=0;return 1;
    }
    if(op==PC_MODULE_FINISH_PUMP) {
        if(in||n||out||m)return -22;return pump_receipts();
    }
    if(op==PC_MODULE_MENU_QUEUE_VIEW) {
        if(in||n||!out||m!=sizeof(struct pc_menu_queue_view))return -22;
        struct pc_menu_queue *q=&storage.menus;
        struct pc_menu_queue_view *v=out;
        v->ready=__atomic_load_n(&q->ready,__ATOMIC_ACQUIRE);
        v->enqueue=__atomic_load_n(&q->enqueue,__ATOMIC_ACQUIRE);
        v->dequeue=__atomic_load_n(&q->dequeue,__ATOMIC_ACQUIRE);
        v->fault=__atomic_load_n(&q->fault,__ATOMIC_ACQUIRE);return 1;
    }
    if((__atomic_load_n(&storage.menus.fault,__ATOMIC_ACQUIRE)||
        (__atomic_load_n(&storage.receipts.fault,__ATOMIC_ACQUIRE)&&
         !(storage.driver.magic&&!storage.writer.magic)))&&
        op!=PC_MODULE_VIEW&&op!=PC_MODULE_WRITER_VIEW&&op!=PC_MODULE_MENU_CALLBACK&&
        op!=PC_MODULE_RECORD_CALLBACK)return -5;
    if(op==PC_MODULE_MENU_PUMP) {
        if(in||n||out||m)return -22;
        return pump_menus();
    }
    if(op!=PC_MODULE_VIEW&&op!=PC_MODULE_WRITER_VIEW&&op!=PC_MODULE_MENU_CALLBACK&&op!=PC_MODULE_RECORD_CALLBACK&&
        op!=PC_MODULE_BEGIN) {
        int receipts=pump_receipts();
        if(receipts==-11)return -16;
        if(receipts<0)return receipts;
        int r=pump_menus();
        if(r==-11)return -16; /* Original call has not returned:keep actions pending. */
        if(r<0&&r!=-16)return r;
        if(r==-16&&(op==PC_MODULE_MENU||op==PC_MODULE_NATIVE_MENU_EVENT))return r;
    }
    switch(op) {
    case PC_MODULE_NATIVE_PREPARE: {
        if(!in||n!=sizeof(struct pc_native_binding)||out||m)return -22;
        if(session.magic||storage.menus.ready)return -16;
        int checked=pc_native_prepare_check(&storage.driver,in);if(checked!=1)return checked;
        __atomic_store_n(&storage.reserved,1,__ATOMIC_RELEASE);
        int r=pc_menu_queue_begin(&storage.menus);if(r!=1)return r;
        return pc_native_prepare(&storage.driver,in);
    }
    case PC_MODULE_NATIVE_CONFIRM:
        if(!in||n!=sizeof(wf_tick)||out||m)return -22;
        return pc_native_confirm(&storage.driver,*(const wf_tick *)in);
    case PC_MODULE_RECORD_CALLBACK: {
        if(in||n||!out||m!=sizeof(struct pc_module_menu_callback))return -22;
        struct pc_module_menu_callback *p=out;p->abi=1;p->reserved=0;
        __UINTPTR_TYPE__ callback;
        __asm__("adr %0, precapture_native_record_callback":"=r"(callback));
        p->code=callback;return 1;
    }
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
        if(storage.driver.magic)return -16;
        int r=precapture_session_begin(&session,p->generation,p->duration_ms,
            p->capacity,p->policy,p->limit,p->epoch,p->flag);
        return r==1?pc_menu_queue_begin(&storage.menus):r;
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
        if(storage.driver.magic)return pc_native_menu(&storage.driver,p->payload,sizeof(p->payload));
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
            if(storage.writer.raw_key!=session.workflow.pending.handle)return -16;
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
    case PC_MODULE_VIEW: {
        if(in||n||!out||m!=sizeof(struct pc_session_view))return -22;
        int r=precapture_session_view(&session,out);
        if(r==1&&(__atomic_load_n(&storage.menus.fault,__ATOMIC_ACQUIRE)||
            __atomic_load_n(&storage.receipts.fault,__ATOMIC_ACQUIRE)))
            ((struct pc_session_view *)out)->status=PC_SESSION_FAULT;
        return r;
    }
    case PC_MODULE_WRITER_RESERVE:
        if(!in||n!=0x150||out||m)return -22;
        if(!session.active||!session.workflow.issued||session.workflow.phase==WF_UNCERTAIN)return -16;
        return precapture_writer_reserve(&storage.writer,&session.workflow.pending,in,n);
    case PC_MODULE_WRITER_RESERVE_NATIVE:
        if(!in||n!=sizeof(struct pc_writer_native_input)||out||m)return -22;
        if(!session.active||!session.workflow.issued||session.workflow.phase==WF_UNCERTAIN)return -16;
        return precapture_writer_reserve_native(&storage.writer,&session.workflow.pending,in,n);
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
    /* Callback-side scope read must remain callable while the serialized
     * driver waits for CP. It observes only the release-published phase. */
    if(op==PC_MODULE_NATIVE_PHASE_FAST){
        if(in||n||!out||m!=sizeof(u32)||((ptr)out&3u))return -22;
        *(u32 *)out=__atomic_load_n(&storage.driver.phase,__ATOMIC_ACQUIRE);return 1;
    }
    u32 expected=0;
    if(!__atomic_compare_exchange_n(&storage.lock,&expected,1,0,
        __ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return -16;
    int result=dispatch(op,in,n,out,m);
    __atomic_store_n(&storage.lock,0,__ATOMIC_RELEASE);
    return result;
}
