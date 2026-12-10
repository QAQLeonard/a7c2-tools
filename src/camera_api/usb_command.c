/* One-shot USB adaptor. Only a child executes the installed command. */
#define _init model_probe
#include "../fl23/native/probe.c"
#undef _init
#include PATCH_MANIFEST
#ifndef USB_API_DIR
#define USB_API_DIR "/tmp/jiritsu/"
#endif
#ifndef USB_API_COMMAND
#define USB_API_COMMAND "/usr/lib/a7c2-tools/ssh/a7c2-api"
#endif
#ifndef USB_API_ENTRY
#define USB_API_ENTRY _init
#endif
static u8 request[52000];
static void exit_child(i64 code){sc(94,code,0,0,0,0,0);for(;;){}}
static void set_signal(i64 sig,u64 handler){
    /* Linux AArch64 rt_sigaction(134): sa_handler at +0, flags/restorer/mask zero. */
    u64 act[4]={handler,0,0,0};
    sc(134,sig,(i64)act,0,8,0,0);
}
static void sync_file(const char *path){
    /* Linux AArch64: O_RDONLY|O_NOFOLLOW|O_CLOEXEC = 0x88000. */
    i64 fd=op(path,0x88000);
    if(fd>=0){sc(82,fd,0,0,0,0,0);cl(fd);}
}
static void sync_dir(const char *path){
    /* Linux AArch64: O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC = 0x8c000. */
    i64 fd=op(path,0x8c000);
    if(fd>=0){sc(82,fd,0,0,0,0,0);cl(fd);}
}
static void finish(i64 status){
    const char *staged=USB_API_DIR "a7c2.api.result.new";
    const char *result=USB_API_DIR "a7c2.api.result";
    /* Linux AArch64: O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC. */
    i64 fd=op(staged,0x880c1);
    if(fd<0)return;
    int failed=write_all(fd,&status,8)||sc(82,fd,0,0,0,0,0);
    i64 closed=sc(57,fd,0,0,0,0,0);
    /* The desktop polls the final name. Keep an interrupted stage for review. */
    if(failed||closed||sc(38,-100,(i64)staged,-100,(i64)result,0,0))return;
    sync_dir(USB_API_DIR);
}
static int equal(const u8 *a,const char *b){u32 i=0;while(b[i]&&a[i]==(u8)b[i])i++;return !b[i]&&!a[i];}
__attribute__((visibility("default"))) void USB_API_ENTRY(void){
#ifndef USB_API_TEST
    model_probe();
    if(report.status||report.index!=16||report.euid){finish(-19);return;}
#else
    sc(35,-100,(i64)(USB_API_DIR "libJit.so"),0,0,0,0);
#endif
    i64 n=read_all(USB_API_DIR "a7c2.api.request",request,sizeof request);
    if(n<4){finish(-22);return;}
    u32 count=request[0],at=1;char *argv[5]={(char*)USB_API_COMMAND,0,0,0,0};
    if(count<1||count>3){finish(-22);return;}
    for(u32 i=0;i<count;i++){
        argv[i+1]=(char*)request+at;u32 begin=at;
        while(at<(u32)n&&request[at])at++;
        if(at>=(u32)n||at-begin>128){finish(-22);return;}at++;
    }
    if(!((count==1&&(equal((u8*)argv[1],"info")||equal((u8*)argv[1],"task")))||
         (count==3&&(equal((u8*)argv[1],"look")||equal((u8*)argv[1],"sound"))))||n-at>51200){finish(-22);return;}
    i64 fd=op(USB_API_DIR "a7c2.api.stdin",0x88241);
    if(fd<0||write_all(fd,request+at,(u32)n-at)||sc(82,fd,0,0,0,0,0)){cl(fd);finish(-5);return;}
    if(sc(57,fd,0,0,0,0,0)){finish(-5);return;}
    /* Detach a bounded monitor; the App waits only for its immediate child. */
    i64 child=sc(220,17,0,0,0,0,0);
    if(child<0){finish(child);return;}
    if(child){int status=0;while(sc(260,child,(i64)&status,0,0,0,0)==-4){}return;}
    i64 monitor=sc(220,17,0,0,0,0,0);
    if(monitor<0){finish(monitor);exit_child(1);}
    if(monitor)exit_child(0);
    sc(157,0,0,0,0,0,0); /* separate the monitor from the USB caller's session */
    /* Reset SIGCHLD to SIG_DFL so wait4(api) never fails with -ECHILD if the
       hosting Sony appFw/im process ignores SIGCHLD or uses SA_NOCLDWAIT. */
    set_signal(17,0);set_signal(13,1);
    u64 limit[2]={65536,65536};sc(163,7,(i64)limit,0,0,0,0);
    if(limit[0]>65536)limit[0]=65536;
    for(u64 i=0;i<limit[0];i++)cl((i64)i);
    i64 api=sc(220,17,0,0,0,0,0);
    if(api<0){finish(api);exit_child(1);}
    if(!api){
        set_signal(1,0);set_signal(2,0);set_signal(13,0);set_signal(15,0);
        const char *names[]={USB_API_DIR "a7c2.api.stdin",USB_API_DIR "a7c2.api.stdout",USB_API_DIR "a7c2.api.stderr"};
        for(i64 i=0;i<3;i++){
            i64 f=op(names[i],i?0x8241:0x8000);
            if(f<0||(f!=i&&sc(24,f,i,0,0,0,0)<0))exit_child(126);
            if(f!=i)cl(f);
        }
        char *env[]={"PATH=/bin:/usr/bin",0};
        sc(221,(i64)USB_API_COMMAND,(i64)argv,(i64)env,0,0,0);exit_child(127);
    }
    int wstatus=0;i64 wait;do{wait=sc(260,api,(i64)&wstatus,0,0,0,0);}while(wait==-4);
    sync_file(USB_API_DIR "a7c2.api.stdout");
    sync_file(USB_API_DIR "a7c2.api.stderr");
    finish(wait<0?wait:(i64)wstatus);exit_child(0);
}
