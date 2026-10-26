/* One-use metadata witness at the original CP -> Liro handoff.
 * No owner/pin/lock/allocator/pixel operations. A handle read here is an
 * observation,not an additional owned RAW reference or a successful save.
 */
#ifndef PRECAPTURE_FRAME_IDENTITY_H
#define PRECAPTURE_FRAME_IDENTITY_H
typedef unsigned int u32;
#define PC_ID_MAGIC 0x36545250u
struct pc_identity_state {u32 magic,phase,nonce,frame,handle,call_word;};
_Static_assert(sizeof(struct pc_identity_state)==24,"identity journal ABI");
void precapture_identity_prepare(void);
void precapture_identity_record(u32 ignored);
void precapture_identity_capture(u32 ignored,const unsigned char *frame);
#endif
