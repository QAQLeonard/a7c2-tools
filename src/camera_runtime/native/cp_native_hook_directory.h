#ifndef CAMERA_CP_NATIVE_HOOK_DIRECTORY_H
#define CAMERA_CP_NATIVE_HOOK_DIRECTORY_H
#include "cp_feature_loader.h"
#define CP_NATIVE_HOOK_ROOT 0x1209fdcu
#define CP_NATIVE_RELEASE_ENTRY (CP_NATIVE_HOOK_ROOT+4u)
#define CP_NATIVE_ARBITRATION_ENTRY (CP_NATIVE_HOOK_ROOT+8u)
#define CP_NATIVE_HOOK_ABI 1u
#define CP_NATIVE_HOOK_SLOTS 4u
/* Platform-owned root. Slot0 is controller state; slots1..3 are callbacks.
 * Storage and published modules remain retained until CP shutdown. */
struct cp_native_hook_directory {
    hr_u32 abi,bytes,addresses[CP_NATIVE_HOOK_SLOTS];
    hr_u32 owners[CP_NATIVE_HOOK_SLOTS],nonces[CP_NATIVE_HOOK_SLOTS];
};
void cp_native_hook_initialize(struct cp_native_hook_directory *);
int cp_native_hook_bind(struct cp_native_hook_directory *,const struct cp_feature_loader *,
    hr_u32 owner,hr_u32 nonce,hr_u32 slot,hr_u32 offset);
#endif
