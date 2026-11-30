#include "ap_mr_packet.h"

/* Original alpha1 II set_push_mr forced branch. Native C2 conversion owns
 * the five existing fields. The real caller supplies forced from input58.
 * A forced cancellation carries MR-off/zero controls plus the added byte;
 * neither frame types nor controller-ready flags are synthesized here. */
void pc_ap_mr_packet_prepare(unsigned char output[PC_AP_MR_EXTENDED_BYTES],
    const unsigned char native[PC_AP_MR_NATIVE_BYTES],unsigned forced){
    for(unsigned i=0;i<PC_AP_MR_NATIVE_BYTES;i++)output[i]=native[i];
    for(unsigned i=PC_AP_MR_NATIVE_BYTES;i<PC_AP_MR_EXTENDED_BYTES;i++)output[i]=0;
    if(forced){
        for(unsigned i=8;i<PC_AP_MR_NATIVE_BYTES;i++)output[i]=0;
        output[16]=1;
    }
}
pc_ap_word pc_ap_mr_send(pc_ap_word target,const unsigned char *native,pc_ap_word bytes,
    pc_ap_word command,void *reply,pc_ap_word reply_bytes,pc_ap_word forced,pc_ap_word sender){
    (void)bytes;
    unsigned char packet[PC_AP_MR_EXTENDED_BYTES];
    pc_ap_mr_packet_prepare(packet,native,(unsigned)forced);
    pc_ap_word (*original)(pc_ap_word,const void*,pc_ap_word,pc_ap_word,void*,pc_ap_word)=(void*)sender;
    return original(target,packet,sizeof(packet),command,reply,reply_bytes);
}
