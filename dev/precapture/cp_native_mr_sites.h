#ifndef CP_NATIVE_MR_SITES_H
#define CP_NATIVE_MR_SITES_H
/* Thumb return identities, qualified against original instructions by the
 * offline gateway composer. These are call locations, not image digests. */
#define PC_MR_REPLY_RETURN 0x359cb1
#define PC_MR_APPLIED_RETURN 0x329f45
#define PC_MR_WORK_COMMIT_RETURN 0x87765d
#define PC_MR_CONTROL_COMMIT_RETURN 0x8776f1
#define PC_MR_WORK_READER_RETURN 0x8777b5
#define PC_MR_CONTROL_READER_RETURN 0x8777eb
#define PC_MR_FIRST_RESULT_RETURN 0x898249
#define PC_MR_FIRST_COMPLETE_RETURN 0x898779
#define PC_MR_SECOND_COMPLETE_RETURN 0x324839
#define PC_MR_MODE_CLEAR_RETURN 0xb0da5f
#endif
