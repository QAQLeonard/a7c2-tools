#ifndef PC_AP_MR_PACKET_H
#define PC_AP_MR_PACKET_H
#define PC_AP_MR_NATIVE_BYTES 16u
#define PC_AP_MR_EXTENDED_BYTES 20u
void pc_ap_mr_packet_prepare(unsigned char output[PC_AP_MR_EXTENDED_BYTES],
    const unsigned char native[PC_AP_MR_NATIVE_BYTES],unsigned forced);
typedef __UINTPTR_TYPE__ pc_ap_word;
/* Same native sender, once, with a stack-local20-byte request that lives
 * until its synchronous return. Reply pointer/size and return are unchanged. */
pc_ap_word pc_ap_mr_send(pc_ap_word,const unsigned char*,pc_ap_word,pc_ap_word,
                       void*,pc_ap_word,pc_ap_word,pc_ap_word);
#endif
