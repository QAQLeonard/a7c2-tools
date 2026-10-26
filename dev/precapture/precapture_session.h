/* Combined switch/shutter/lifecycle controller;not an installed camera feature.
 * One serialized owner must deliver real native switch/button events,retained
 * frames and matched service completions. All ordinary AF/AE/S2 processing
 * must continue. Return values here NEVER consume an original button event.
 * The embedded workflow still needs native source/clock/pixel/writer/fence
 * bindings. No menu widget,device I/O,placement or installer is supplied.
 */
#ifndef PRECAPTURE_SESSION_H
#define PRECAPTURE_SESSION_H
#include "capture_workflow.h"

#define PC_SESSION_MAGIC 0x31534350u
#define PC_SESSION_DEFAULT_MS 500u
enum pc_session_status { PC_SESSION_OFF,PC_SESSION_READY,PC_SESSION_CAPTURING,
    PC_SESSION_ENDING,PC_SESSION_FAULT };
enum pc_session_trigger { PC_SESSION_HALF=1,PC_SESSION_AF_ON=2,PC_SESSION_BOTH=3 };
struct pc_session_buttons { u32 half,full;wf_tick full_tick; };
struct pc_session_native_buttons { u32 half,af_on,full,reserved;wf_tick full_tick; };
struct pc_session_view {
    u32 status,requested_on,active,generation,result,saved,held,duration_ms,trigger;
};
struct pc_session {
    struct wf_state workflow;
    u32 magic,requested_on,active,half,full,early_full,result,trigger,raw_buttons,reserved;
};
_Static_assert(sizeof(struct pc_session_buttons)==16,"session button ABI");
_Static_assert(sizeof(struct pc_session_native_buttons)==24,"native button ABI");
_Static_assert(sizeof(struct pc_session_view)==36,"session view ABI");
_Static_assert(sizeof(struct pc_session)==960,"session state ABI");

/* Fresh zero owned storage. Duration0 selects500ms;capacity is a structural
 * bound,not a statement about available camera RAW memory. The remaining
 * inputs are the adapter's independently qualified native baseline.
 * Initial requested state is always OFF;this function issues no action.
 */
int precapture_session_begin(struct pc_session *,u32 generation,u32 duration_ms,
    u32 capacity,u32 original_policy,u32 original_limit,u32 parameter_epoch,
    u32 original_flag);
int precapture_session_switch(struct pc_session *,u32 requested_on);
/* Actual target menu values differ from the internal trigger bitmask:
 * switch0=On/1=Off;trigger0=Both/1=Half/2=AF;time0..19=5..1000ms.
 * These are native menu row values,NOT Backup keys or CP packet fields.
 * This backend does not itself register or patch the native menu callbacks.
 */
int precapture_session_menu(struct pc_session *,u32 native_switch,u32 native_time,
    u32 native_trigger);
/* Original AP command6c eight-byte payload. Caller preserves the original
 * event and supplies a stable copied payload. Only bytes0..2 are interpreted;
 * the other camera settings stay owned by their original consumers. OFF has
 * zero duration/trigger and cancels/drains with the previous configuration.
 */
int precapture_session_native_menu_packet(struct pc_session *,const u8 *,u32);
/* full_tick uses the SAME qualified normalized2MHz exposure clock as the
 * workflow's frames. Neither these inputs nor monotonicity prove a clock
 * domain or a physical S2 edge. Off still observes button levels,so enabling
 * while half-held cannot silently start readout. Full press during preparation
 * cancels that preparation and leaves ordinary native full-press untouched.
 */
int precapture_session_buttons(struct pc_session *,const struct pc_session_buttons *);
int precapture_session_native_buttons(struct pc_session *,const struct pc_session_native_buttons *);
int precapture_session_next(struct pc_session *,struct wf_action *);
int precapture_session_complete(struct pc_session *,const struct wf_completion *);
int precapture_session_frame(struct pc_session *,u32 generation,u32 serial,
    const struct wf_frame *,const u8 *native_frame);
int precapture_session_view(const struct pc_session *,struct pc_session_view *);
#endif
