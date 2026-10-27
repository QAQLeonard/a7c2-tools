/* Versioned CP module image. A larger code/state requirement is an explicit
 * new allocation/layout review,never permission to extend into adjacent RAM.
 */
#ifndef PRECAPTURE_HIGH_MODULE_FORMAT_H
#define PRECAPTURE_HIGH_MODULE_FORMAT_H
#define PC_HIGH_IMAGE_MAGIC 0x31435048u
#define PC_HIGH_IMAGE_VERSION 5u
#define PC_HIGH_HEADER_BYTES 176u
#define PC_HIGH_CODE_CAPACITY 8192u
#define PC_HIGH_STATE_CAPACITY 96u
#define PC_HIGH_RUNTIME_ABI 4u
#define PC_HIGH_EXPORTS 13u
#define PC_HIGH_LIFETIME_BASE 0x1b87da0u
#define PC_HIGH_LIFETIME_BYTES 608u
#define PC_HIGH_ADMISSION_MARKER 0xa71c4e29u
#define PC_HIGH_PROBE_SIGNATURE 0x32585043u
#define PC_HIGH_ADMISSION_REQUEST 0x344d4441u
#define PC_HIGH_LOAD_ONLY_OFF 1u
enum pc_high_export {
    PC_HIGH_INITIALIZE=1,PC_HIGH_RESOLVE,PC_HIGH_QUEUE,PC_HIGH_REPLAY,
    PC_HIGH_BUTTON,PC_HIGH_FRAME,PC_HIGH_REFERENCE,PC_HIGH_RETENTION,
    PC_HIGH_RELEASE,PC_HIGH_PROBE,PC_HIGH_CAPTURE_LIFETIME,PC_HIGH_DROP_LIFETIME,PC_HIGH_SAVED_LIFETIME
};
struct pc_high_export_record {unsigned int slot,offset;};
struct pc_high_image_header {
    unsigned int magic,version,header_bytes,source_tag;
    unsigned int runtime_ABI,code_bytes,code_capacity,state_bytes;
    unsigned int export_count,code_digest,export_digest,flags,reserved[4];
    struct pc_high_export_record exports[PC_HIGH_EXPORTS];
    unsigned int padding[2];
};
_Static_assert(sizeof(struct pc_high_image_header)==PC_HIGH_HEADER_BYTES,"CP module header ABI");
#endif
