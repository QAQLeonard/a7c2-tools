/* Wi-Fi events start/stop SSH. Blocking netlink poll; no polling/timers. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#ifndef WIFI_SSH_TEST
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#endif
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifndef SERVICE_ROOT
#define SERVICE_ROOT "/usr/lib/a7c2-tools/ssh"
#endif
#ifndef STATE_ROOT
#define STATE_ROOT "/tmp_wbshd"
#endif
#ifndef BUSYBOX
#define BUSYBOX "/bin/busybox"
#endif
#ifndef STOP_TERM_STEPS
#define STOP_TERM_STEPS 30
#endif
#ifndef STOP_KILL_STEPS
#define STOP_KILL_STEPS 10
#endif
#ifndef STOP_STEP_MS
#define STOP_STEP_MS 50
#endif
static volatile sig_atomic_t quitting,child_changed;
static int wake_pipe[2]={-1,-1};
static void wake_write(void) {
    int saved=errno;
    if(wake_pipe[1]>=0){unsigned char b=1;ssize_t r=write(wake_pipe[1],&b,1);(void)r;}
    errno=saved;
}
static void stop_signal(int sig){(void)sig;quitting=1;wake_write();}
static void child_signal(int sig){(void)sig;child_changed=1;wake_write();}
static void drain_wake(void) {
    unsigned char buf[64];
    while(wake_pipe[0]>=0&&read(wake_pipe[0],buf,sizeof(buf))>0){}
}
static int open_wake_pipe(void) {
    if(pipe(wake_pipe))return -1;
    for(int i=0;i<2;i++){
        int fl=fcntl(wake_pipe[i],F_GETFL,0);
        if(fl<0||fcntl(wake_pipe[i],F_SETFL,fl|O_NONBLOCK)||fcntl(wake_pipe[i],F_SETFD,FD_CLOEXEC)){
            close(wake_pipe[0]);close(wake_pipe[1]);wake_pipe[0]=wake_pipe[1]=-1;return -1;
        }
    }
    return 0;
}
static void wifi_address(char *out,size_t size) {
    struct ifaddrs *all=NULL;out[0]=0;if(getifaddrs(&all))return;
    for(struct ifaddrs *a=all;a;a=a->ifa_next) {
        if(!a->ifa_name||!a->ifa_addr||a->ifa_addr->sa_family!=AF_INET)continue;
        if((a->ifa_flags&IFF_LOOPBACK)||!(a->ifa_flags&IFF_UP)||!(a->ifa_flags&IFF_RUNNING))continue;
        char path[128];snprintf(path,sizeof(path),"/sys/class/net/%s/wireless",a->ifa_name);struct stat st;
        if(stat(path,&st)&&strncmp(a->ifa_name,"wlan",4)&&strncmp(a->ifa_name,"p2p",3))continue;
        struct sockaddr_in *address=(struct sockaddr_in*)a->ifa_addr;
        if(address->sin_addr.s_addr&&inet_ntop(AF_INET,&address->sin_addr,out,size))break;
    }
    freeifaddrs(all);
}
static void cleanup_session_dir(void) {
    unlink(STATE_ROOT "/a7c2-ssh-boot/dropbear");
    unlink(STATE_ROOT "/a7c2-ssh-boot/hostkey");
    unlink(STATE_ROOT "/a7c2-ssh-boot/password.hash");
    unlink(STATE_ROOT "/a7c2-ssh-boot/authorized_keys");
    unlink(STATE_ROOT "/a7c2-ssh-boot/dropbear.pid");
    rmdir(STATE_ROOT "/a7c2-ssh-boot");
}
static int reap_child(pid_t *child) {
    if(*child<=0)return 0;
    pid_t pid=*child;
    siginfo_t status={0};
    if(waitid(P_PID,(id_t)pid,&status,WEXITED|WNOHANG|WNOWAIT)){
        if(errno!=ECHILD)return 0;
    }else{
        if(!status.si_pid)return 0;
        /* Keep the leader's ID reserved until its remaining group is stopped.
           Camera write transactions detach from this group before writing. */
        kill(-pid,SIGKILL);
        if(waitpid(pid,NULL,WNOHANG)!=pid)return 0;
    }
    *child=0;
    cleanup_session_dir();
    return 1;
}
static int wait_child_bounded(pid_t *child,int steps) {
    for(int i=0;i<steps;i++) {
        if(reap_child(child))return 1;
        struct timespec ts={.tv_sec=STOP_STEP_MS/1000,.tv_nsec=(STOP_STEP_MS%1000)*1000000L};
        nanosleep(&ts,NULL);
    }
    return reap_child(child);
}
static void detach_daemon(void) {
    (void)setsid();
    if(chdir("/")){/* best-effort root cwd */}
    struct rlimit rl={.rlim_cur=1024,.rlim_max=1024};
    if(getrlimit(RLIMIT_NOFILE,&rl)||rl.rlim_cur>1024)rl.rlim_cur=1024;
    for(rlim_t fd=3;fd<rl.rlim_cur;fd++)close((int)fd);
}
static int stop_service(pid_t *child) {
    if(*child<=0||reap_child(child))return 1;
    pid_t pid=*child;
    if(kill(-pid,SIGTERM)&&errno==ESRCH)kill(pid,SIGTERM);
    if(wait_child_bounded(child,STOP_TERM_STEPS))return 1;
    kill(-pid,SIGKILL);kill(pid,SIGKILL);
    return wait_child_bounded(child,STOP_KILL_STEPS);
}
#ifndef WIFI_SSH_TEST
int main(void) {
    detach_daemon();
    int lock=open(STATE_ROOT "/a7c2-wifi-ssh.lock",O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
    if(lock<0||flock(lock,LOCK_EX|LOCK_NB)){if(lock>=0)close(lock);return 1;}
    if(open_wake_pipe()){close(lock);return 2;}
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);
    struct sockaddr_nl address={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK|RTMGRP_IPV4_IFADDR};
    if(fd<0||bind(fd,(struct sockaddr*)&address,sizeof(address))){
        if(fd>=0)close(fd);close(wake_pipe[0]);close(wake_pipe[1]);close(lock);return 2;
    }
    struct sigaction stop_act={.sa_handler=stop_signal};sigemptyset(&stop_act.sa_mask);
    sigaction(SIGTERM,&stop_act,NULL);sigaction(SIGINT,&stop_act,NULL);sigaction(SIGHUP,&stop_act,NULL);
    struct sigaction chld_act={.sa_handler=child_signal,.sa_flags=SA_NOCLDSTOP};sigemptyset(&chld_act.sa_mask);
    sigaction(SIGCHLD,&chld_act,NULL);
    signal(SIGPIPE,SIG_IGN);
    pid_t child=0;char active[INET_ADDRSTRLEN]={0};
    while(!quitting) {
        if(child_changed){child_changed=0;drain_wake();reap_child(&child);}
        char ready[INET_ADDRSTRLEN];wifi_address(ready,sizeof(ready));
        if(strcmp(ready,active)&&stop_service(&child)) {
            snprintf(active,sizeof(active),"%s",ready);
            if(active[0]&&!quitting) {
                sigset_t blocked,previous;sigemptyset(&blocked);
                sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
                sigaddset(&blocked,SIGHUP);sigaddset(&blocked,SIGCHLD);
                sigprocmask(SIG_BLOCK,&blocked,&previous);
                child=fork();
                if(!child){
                    signal(SIGTERM,SIG_DFL);signal(SIGINT,SIG_DFL);signal(SIGHUP,SIG_DFL);
                    signal(SIGCHLD,SIG_DFL);signal(SIGPIPE,SIG_DFL);
                    setpgid(0,0);close(fd);close(lock);close(wake_pipe[0]);close(wake_pipe[1]);
                    sigprocmask(SIG_SETMASK,&previous,NULL);
                    execl(BUSYBOX,"busybox","sh",SERVICE_ROOT "/boot.sh",active,(char*)0);_exit(127);
                }
                if(child>0)setpgid(child,child);
                else {child=0;active[0]=0;}
                sigprocmask(SIG_SETMASK,&previous,NULL);
            }
        }
        if(quitting)break;
        reap_child(&child);
        struct pollfd fds[2]={{.fd=fd,.events=POLLIN},{.fd=wake_pipe[0],.events=POLLIN}};
        int pr=poll(fds,2,-1);
        if(pr<0){if(errno==EINTR)continue;break;}
        if(fds[1].revents&POLLIN)drain_wake();
        if(quitting)break;
        if(fds[0].revents&(POLLIN|POLLERR|POLLHUP|POLLNVAL)) {
            int fatal=0;
            for(int k=0;k<64;k++) {
                char messages[8192];ssize_t n=recv(fd,messages,sizeof(messages),MSG_DONTWAIT);
                if(n>0)continue;
                if(n==0){fatal=1;break;}
                if(errno==EAGAIN||errno==EWOULDBLOCK)break;
                if(errno==EINTR||errno==ENOBUFS)continue;
                fatal=1;break;
            }
            if(fatal)break;
        }
    }
    int stopped=stop_service(&child);
    if(stopped)cleanup_session_dir();
    close(fd);close(wake_pipe[0]);close(wake_pipe[1]);close(lock);return stopped?0:1;
}
#endif
