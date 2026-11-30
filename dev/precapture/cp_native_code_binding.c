/* Target-specific implementation of cp_code_operations, using original
 * Sony wrappers. Must be called from the qualified serialized CP owner;
 * this file is not a firmware installer or proof of live cache coherence. */
#include "cp_code_publication.h"
typedef __UINTPTR_TYPE__ cp_ptr;
int cp_native_code_mapping(hr_u32 address,struct cp_code_mapping *result){
    int(*physical)(hr_u32,hr_u32*)=(void*)(cp_ptr)0x611b00u;
    int(*attributes)(hr_u32,hr_u32*)=(void*)(cp_ptr)0x611ddcu;
    int status=physical(address,&result->physical);
    return status?status:attributes(address,&result->flags);
}
void cp_native_code_clean(hr_u32 address,hr_u32 bytes){
    void(*original)(hr_u32,hr_u32)=(void*)(cp_ptr)0x61207cu;original(address,bytes);
}
int cp_native_code_protect(hr_u32 address,hr_u32 bytes,hr_u32 flags){
    int(*original)(void*,hr_u32,hr_u32,hr_u32,hr_u32,int)=(void*)(cp_ptr)0x61b380u;
    return original((void*)(cp_ptr)0x1a93d44u,address,bytes,flags,1u,-1);
}
int cp_native_code_tlb(hr_u32 address,hr_u32 bytes,hr_u32 mask){
    int(*original)(hr_u32,hr_u32,hr_u32)=(void*)(cp_ptr)0x611f8cu;
    return original(address,bytes,mask);
}
int cp_native_code_instructions(hr_u32 address,hr_u32 bytes,hr_u32 mask){
    int(*dispatch)(void(*)(hr_u32,hr_u32),hr_u32,hr_u32,hr_u32)=(void*)(cp_ptr)0x614348u;
    return dispatch((void*)(cp_ptr)0x61202cu,address,bytes,mask);
}
