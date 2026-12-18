#ifndef PRECAPTURE_CP_PARAMETER_BINDINGS_H
#define PRECAPTURE_CP_PARAMETER_BINDINGS_H
#include "cp_control_state.h"
struct pc_parameter_header;
struct pc_parameter_memory {
    void *(*allocate)(u32);
    void (*release)(void *);
};
struct pc_parameter_sync {
    u32 (*enter)(void);
    void (*leave)(u32);
};
/* Missing alpha1 II header enable value, owned outside the C2 layout.
 * Cache capture runs at native parameter construction; header attachment
 * runs at the qualified Frame+0x20 copy before the object is published.
 * No pixel buffer or image reference is allocated by this component. */
struct pc_parameter_bindings {
    u32 cache_valid,cache_id,cache_enabled,headers;
    struct pc_parameter_memory memory;
    struct pc_parameter_sync sync;
    struct pc_parameter_header *first;
    /* C2 has16 native prepared entries. Only the donor's additional scalar
     * lives here; native descriptors, ownership flags and RAW remain native. */
    unsigned short prepared_count[16];
};
void pc_parameter_capture(struct pc_parameter_bindings *,u32,u32);
u32 pc_parameter_snapshot(struct pc_parameter_bindings *,u32);
int pc_parameter_bind_header(struct pc_parameter_bindings *,void *,u32);
u32 pc_parameter_header_enabled(struct pc_parameter_bindings *,const void *);
/* Constructor-time text snapshot. Shares the existing final-delegate node;
 * writers read these four captured bytes, never the current menu/bank. */
int pc_parameter_bind_look_id(struct pc_parameter_bindings *,void *,const u8 *);
int pc_parameter_read_look_id(struct pc_parameter_bindings *,const void *,u8 *);
/* Donor parent+5B70 is absent in C2; use existing final-delegate metadata. */
int pc_parameter_bind_display(struct pc_parameter_bindings *,void *);
u32 pc_parameter_display_pending(struct pc_parameter_bindings *,const void *);
void pc_parameter_display_store(struct pc_parameter_bindings *,const void *,u32);
/* Parent-owned auxiliary value: same native member-delegate lifetime as
 * Frame metadata, without borrowing an occupied native object member. */
int pc_parameter_bind_auxiliary(struct pc_parameter_bindings *,void *,u32);
int pc_parameter_read_auxiliary(struct pc_parameter_bindings *,const void *,u32 *);
/* Reuse the already owned Frame metadata. These never allocate another
 * node, never add an image reference, and disappear with original final Drop.
 * A missing binding returns FFFFFFFF snapshots, as in the donor constructor. */
/* which=0 CapID, which=1 RawNum. Independent stores cannot erase the other
 * producer's sample, even when the original tasks interleave. */
void pc_parameter_store_pressure(struct pc_parameter_bindings *,const void *,u32,u32);
void pc_parameter_read_pressure(struct pc_parameter_bindings *,const void *,u32 *);
void pc_parameter_prepared_count_store(struct pc_parameter_bindings *,u32,u32);
u32 pc_parameter_prepared_count_take(struct pc_parameter_bindings *,u32);
void pc_parameter_store_allocated_count(struct pc_parameter_bindings *,const void *,u32);
u32 pc_parameter_allocated_count(struct pc_parameter_bindings *,const void *);
__attribute__((visibility("hidden"))) u32 pc_parameter_native_enter(void);
__attribute__((visibility("hidden"))) void pc_parameter_native_leave(u32);
void pc_parameter_native_sync_initialize(struct pc_parameter_sync *);
#endif
