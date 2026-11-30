#ifndef CP_PRECAPTURE_NATIVE_BRIDGE_H
#define CP_PRECAPTURE_NATIVE_BRIDGE_H
#include "cp_backend.h"
struct pc_native_proxy {u32 *vtable;u32 original,kind;};
struct pc_native_bridge {
    u32 proxy_vtable[3];
    struct pc_native_proxy proxies[2];
    u32 controller_vtable[15];
    u32 attached;
    struct precapture_owner_view owner;
};
__attribute__((visibility("hidden"))) struct pc_native_bridge *precapture_feature_bridge(void);
__attribute__((visibility("hidden"))) u32 precapture_feature_controller_vtable(void);
int precapture_native_bridge_attach(void);
int precapture_native_bridge_detach(void);
#endif
