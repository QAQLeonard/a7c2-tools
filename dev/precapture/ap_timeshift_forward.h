#ifndef PC_AP_TIMESHIFT_FORWARD_H
#define PC_AP_TIMESHIFT_FORWARD_H
typedef unsigned int pc_ap_u32;
typedef unsigned char pc_ap_u8;
struct pc_ap_timeshift_listener {
    void *guard;
    void *const volatile *slot;
};
struct pc_ap_timeshift_end_main {
    void *guard;
    volatile pc_ap_u8 *pending;
    void *condition;
    void (*enter)(void *);
    void (*leave)(void **);
    void (*notify_waiters)(void *);
    void (*post_infra)(void *);
    pc_ap_u32 infra_code;
};
struct pc_ap_timeshift_forward {
    void *(*allocate)(unsigned long);
    void (*release)(void *);
    void (*enter)(void *);
    void (*leave)(void **);
    struct pc_ap_timeshift_listener listeners[4];
    struct pc_ap_timeshift_end_main end_main;
};
/* Caller supplies an original validated FW notification header. Positive
 * return1..4 identifies a handled notification, NEVER capture/card completion.
 * The raw message stays owned by the original receive loop. End-main uses
 * native C2 capture wait state and its own infrastructure event number. */
int pc_ap_timeshift_forward_listener(const struct pc_ap_timeshift_forward *,const pc_ap_u8 *);
#endif
