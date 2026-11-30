#ifndef CP_NATIVE_CONTROL_ABI_H
#define CP_NATIVE_CONTROL_ABI_H
#define CP_NATIVE_CONTROL_RUNTIME_BYTES 96u
#define CP_NATIVE_CONTROL_CALLBACK_ABI 0x34504350u
/* Slot0 controller extension. Populate before publishing its state pointer.
 * The first96 bytes retain the existing runtime layout. */
struct cp_native_control_callbacks {
    unsigned abi,frame_parameter,parameter_dispatch,reference,queue_configure;
};
#endif
