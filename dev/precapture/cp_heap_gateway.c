/* Minimal firmware adapter for the shared heap-region mechanism. No sensor,
 * RAW allocation, feature callback, image-memory access or executable seal. */
#include "cp_heap_region.h"
#include "cp_heap_gateway_profile.h"
typedef unsigned char byte;
typedef __UINTPTR_TYPE__ address;
#define REQUEST_MAGIC 0x314d454du
#define REPLY_MAGIC 0x324d454du
static const struct cp_heap_operations heap_operations={(void*)(address)0x618aecu,
    (void*)(address)0x618b8cu,(void*)(address)0x1a9ddb0u};
static hr_u32 word(const byte*p){return (hr_u32)p[0]|(hr_u32)p[1]<<8|(hr_u32)p[2]<<16|(hr_u32)p[3]<<24;}
__attribute__((visibility("default")))
int cp_heap_gateway(const byte *root,const byte *message){
    int(*original)(const void*,const void*)=(void*)(address)0x4b3e91u;
    if(message[0]!=5u||message[2]!=0x72u||message[3]!=0x41u)return original(root,message);
    hr_u32(*size)(const void*)=(void*)(address)0xbec28fu;
    hr_u32(*origin)(const void*)=(void*)(address)0xbec02bu;
    int(*reply)(const void*,hr_u32,hr_u32)=(void*)(address)0x8daa15u;
    hr_u32 bytes=size(message),source=origin(message);
    if((address)root!=0x1a52b38u||source!=0x80020002u||bytes<8u)return -22;
    struct cp_heap_region *s=(void*)(address)HEAP_GATEWAY_STATE;
    int status=-22;
    if(bytes==32u&&!message[1]&&word(message+8)==REQUEST_MAGIC&&!word(message+28))
        status=cp_heap_region_command(s,&heap_operations,word(message+12),word(message+16),word(message+20),word(message+24));
    hr_u32 out[16];out[0]=0x41720001u;out[1]=word(message+4);out[2]=REPLY_MAGIC;out[3]=1;
    out[4]=(hr_u32)status;out[5]=s->phase;out[6]=s->nonce;
    out[7]=s->raw;out[8]=s->base;out[9]=s->bytes;out[10]=s->allocation_bytes;
    out[11]=s->alignment;out[12]=s->alloc_calls;out[13]=s->free_calls;
    out[14]=(hr_u32)s->error;out[15]=*heap_operations.root;
    return reply(out,sizeof(out),source)?-5:1;
}
