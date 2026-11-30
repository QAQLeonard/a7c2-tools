/* Target entry bindings, still no boot/code-page hook or installer.
 * The original queue is the sole writer of settings/control state. Runtime
 * publication must precede these calls; missing readiness forwards ordinary
 * events and rejects private commands/events without native unsupported dispatch.
 */
#include "cp_runtime.h"
#include "cp_lifetime_trace.h"
#include "high_module_format.h"
#include "cp_flight_recorder.h"
typedef __UINTPTR_TYPE__ uptr;

static int dispatch(struct precapture_runtime *r, int action) {
    if (action != PRECAPTURE_NEED_OWNER)
        return action;
    if (!r)
        return -95;
    if (precapture_target_retention_enqueue(r->state.generation,
            r->state.control.pending_enabled ? r->state.control.duration_ms : 0)) {
        return precapture_backend_owner_failure(&r->state,&r->operations);
    }
    return 1;
}

int precapture_runtime_queue(struct precapture_runtime *r, u32 tag,
                             const u8 *root, const u8 *message) {
#ifndef PRECAPTURE_DYNAMIC_RUNTIME
    struct precapture_runtime *candidate=r;
#endif
    struct precapture_owner_view view;
    u32 bytes, command, origin;
    u32 (*native_size)(const void *) = (u32 (*)(const void *))(uptr)0xbec28fu;
    u32 (*native_origin)(const void *) = (u32 (*)(const void *))(uptr)0xbec02bu;
    int result;
    r = precapture_target_runtime_resolve(r, tag);
    if (!message || ((uptr)message & 3u))
        return -22;
    bytes = native_size(message);
    if (bytes < 4 || bytes > 0x1000)
        return -22;
    command = (u32)message[2] | (u32)message[3] << 8;
    if (message[0] != 5 || (command != 0x4172 && command != 0x4173)) {
#ifdef PRECAPTURE_DYNAMIC_RUNTIME
        /* The native message length is already available here. */
        if(*(const u32*)message!=0u||bytes<8u||*(const u32*)(message+4)!=0x8240u)return 0;
        if(!r||(uptr)root!=0x1a52b38u)return -95;
        if(bytes>=16u)precapture_flight_record(PC_FLIGHT_QUEUE,*(const u32*)(message+8),*(const u32*)(message+12),r->state.control.stage,r->state.requested);
        return dispatch(r,precapture_target_task_event(&r->state,&r->operations,
            root+0x98,(const u32*)(message+4),bytes-4u));
#else
        return dispatch(r, precapture_target_queue_event(r ? &r->state : 0,
            r ? &r->operations : 0, root, message));
#endif
    }
    /* Known private wire requests must never reach the stock command table. */
    if (message[1])
        return -22;
    if ((uptr)root != 0x1a52b38u)
        return -95;
#ifdef PRECAPTURE_DYNAMIC_RUNTIME
    if(!r)return -95;
#endif
#ifndef PRECAPTURE_DYNAMIC_RUNTIME
    if (!r && tag != PRECAPTURE_RUNTIME_ACCEPTED_TAG)
        return -95;
#endif
#if PRECAPTURE_HIGH_LIFETIME_TRACE || defined(PRECAPTURE_FIXED_RESIDENT)
    if(command==0x4172&&bytes==20)
        return precapture_lifetime_query(message,bytes,native_origin(message));
#endif
    if (bytes != (command == 0x4172 ? 16u : 12u) &&
        !(command == 0x4172 && bytes == 12))
        return -22;
#ifndef PRECAPTURE_DYNAMIC_RUNTIME
    if (!r) {
        /* The accepted source gets its own declared96-byte data extension.
         * Initialize ONLY in the original serialized S1 queue,after a valid
         * explicit configuration and native owner-layout checks. Read-only
         * queries,enable-only requests and ordinary events never initialize.
         * No startup task,unowned BSS slot or cross-task lazy writer is used.
         */
        if (command != 0x4172 || bytes != 16)
            return -95;
        /* setting validates its packet and writes only trigger/duration;
         * it reads no existing state fields. Avoid a compiler-runtime clear.
         */
        struct precapture_control checked;
        if (precapture_cp_setting(&checked,message,bytes)!=1)
            return -22;
#if PRECAPTURE_HIGH_LIFETIME_TRACE
        u32 nonce=*(const u32 *)(message+4);
        if(checked.trigger||checked.duration_ms||!nonce||nonce>0x7fffffffu||native_origin(message)!=0x80020002u)
            return -22; /* Only the original AP's explicit first OFF request. */
#endif
        result=precapture_target_bind_owner(&view,root+0x98,
            (const u8 *)(uptr)0x165a720u,(void *)(uptr)0x1a52b34u);
        if (result<0)return result;
        result=precapture_target_runtime_initialize(candidate,tag);
        if (result<0)return result;
        r=precapture_target_runtime_resolve(candidate,tag);
        if (!r)return -95;
#if PRECAPTURE_HIGH_LIFETIME_TRACE
        precapture_lifetime_initialize(nonce);
        *(volatile u32 *)(uptr)0x10c6ffcu^=PC_HIGH_ADMISSION_MARKER;
#endif
    }
#endif
#ifdef PRECAPTURE_DYNAMIC_RUNTIME
    if(command==0x4173&&message[8]){
        extern __attribute__((visibility("hidden"))) int precapture_feature_ready(void);
        if(!precapture_feature_ready())return -95;
    }
#endif
    result = precapture_target_bind_owner(&view, root + 0x98,
        (const u8 *)(uptr)0x165a720u, (void *)(uptr)0x1a52b34u);
    if (result < 0)
        return result;
    if (command == 0x4172 && bytes == 12) {
        origin = native_origin(message);
        return precapture_backend_query(&r->state,&r->operations,r->source_tag,
                                         message,bytes,origin);
    }
    if (command == 0x4172) {
        /* Reconfigure only while fully disabled. Disable/configure/enable is
         * explicit: changing trigger/duration in a live retention transaction
         * needs an additional native transition, not naked multiword stores.
         */
        if (r->state.fault || r->state.control.enabled || r->state.requested ||
            r->state.cancel_sent || r->state.control.stage)
            return -16;
        return precapture_cp_setting(&r->state.control, message, bytes);
    }
    /* A disabled trigger cannot arm frame routing without a start source. */
    if (message[8] && (!r->state.control.trigger || r->state.control.trigger > 3 ||
        r->state.control.duration_ms < 5 || r->state.control.duration_ms > 1000))
        return -22;
    origin = native_origin(message); /* Actual IPC allocation prefix only. */
    return precapture_backend_begin(&r->state, &r->operations,
                                    view.message_owner, message, bytes, origin);
}

int precapture_runtime_replay(struct precapture_runtime *r, u32 tag,
                              const u8 *controller, const u32 *event) {
    r = precapture_target_runtime_resolve(r, tag);
    return dispatch(r, precapture_target_replay_event(r ? &r->state : 0,
        r ? &r->operations : 0, controller, event));
}

int precapture_runtime_button(struct precapture_runtime *r, u32 tag, const u8 *controller) {
    r = precapture_target_runtime_resolve(r, tag);
    if (!r)
        return 0;
    return precapture_target_button_event(&r->state, &r->operations, controller);
}

u32 precapture_runtime_frame(struct precapture_runtime *r, u32 tag, u32 context, u32 mode,
                             u32 subtype) {
    r = precapture_target_runtime_resolve(r, tag);
    return precapture_target_frame_gate(r ? &r->state : 0, context, mode, subtype);
}

u32 precapture_runtime_reference(struct precapture_runtime *r, u32 tag,
                                u32 flags, u32 pressed, u32 recording) {
    r = precapture_target_runtime_resolve(r, tag);
    return precapture_target_reference_flags(r ? &r->state : 0, flags, pressed, recording);
}
