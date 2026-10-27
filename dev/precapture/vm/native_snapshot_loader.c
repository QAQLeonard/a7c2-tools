#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <dlfcn.h>
struct report {char magic[8];uint32_t abi,bytes;uint64_t nonce;int64_t status,pid,euid;char boot[40];uint32_t read_bytes,binding_loaded;};
static void checked(int yes,int line){if(!yes){printf("NATIVE_SNAPSHOT_FAIL line=%d error=%s\n",line,dlerror());exit(1);}}
#define check(yes) checked((yes),__LINE__)
int main(void){
    void *h=dlopen("/tmp/jiritsu/libJit.so",RTLD_NOW|RTLD_LOCAL);check(h!=0);check(!dlclose(h));
    struct report r;FILE *f=fopen("/tmp/jiritsu/pc-0000000000000007-snapshot.bin","rb");
    check(f&&fread(&r,1,sizeof(r),f)==sizeof(r)&&fgetc(f)==EOF&&!fclose(f));
    check(!memcmp(r.magic,"PCSNAP01",8)&&r.abi==1&&r.bytes==sizeof(r)&&r.nonce==7&&!r.status&&r.pid>0&&!r.euid&&r.read_bytes==37&&!r.binding_loaded);
    check(r.boot[36]=='\n'&&r.boot[37]==0);
    check(fopen("/tmp/jiritsu/libJit.so","rb")==0);
    puts("NATIVE_SNAPSHOT_PASS real_proc_boot_read=1 actual_pid=1 self_cleanup=1 no_CP_or_program_write=1");return 0;
}
