/* Read the actual upstream request admission predicate only. No imaging
 * model, hash/checksum routine, guest VM, API write or camera is invoked. */
#include <stdio.h>
#include "functional-camera-abi.h"
int main(void){
    unsigned char request[16]={5,0,0x38,0x40};
    const unsigned modes[]={2,3,8,9,10,12,13};
    printf("{\"camera_IO\":false,\"imaging_model_executed\":false,\"hash_executed\":false,\"request_gate\":[");
    for(unsigned i=0;i<sizeof(modes)/sizeof(modes[0]);i++){
        request[8]=(unsigned char)modes[i];
        printf("%s{\"subtype\":%u,\"accepted\":%s}",i?",":"",modes[i],
            fcam_capture_input_valid(request,sizeof(request))?"true":"false");
    }
    puts("]}");return 0;
}
