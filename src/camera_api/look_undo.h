/* Internal bounded undo records. Input never selects a file or an offset. */
#include <dirent.h>
#define UNDO_LIMIT 256
struct undo_row { int fd; off_t at, size; size_t count; unsigned char *before; unsigned file_id; int owns_fd, extended, attempted; };
static struct undo_row undo_rows[UNDO_LIMIT];
static unsigned undo_count;
static int undo_fd=-1,undo_created,undo_active,undo_rolled_back,undo_commit_attempted;
static off_t undo_end;
static char undo_path[640];
static const char *icon_names[]={"image_00_32_IPSX.uxc","image_01_32_IPSX.uxc",
                               "image_00_23_IPSX.uxc","image_01_23_IPSX.uxc"};
static const char *audio_names[]={"custom-shutter.bin","custom-shutter-a.bin","custom-shutter-b.bin"};
static int undo_file_path(unsigned id,char *out,size_t size) {
    if(id<name_count+5||id>name_count+8)return bad("undo-target");
    snprintf(out,size,"%s/usr/share/avsystemsound/%s",root,
        id==name_count+8?"custom.txt":audio_names[id-name_count-5]);return 0;
}
static int sync_setting_dir(const char *open_err,const char *sync_err) {
    char parent[640];path(parent,sizeof parent,"/setting");
    int directory=open(parent,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(directory<0)return bad(open_err);
    int synced=fsync(directory);
    if(close(directory))synced=-1;
    return synced?bad(sync_err):0;
}
static int undo_sync_audio(void) {
    char p[640];path(p,sizeof p,"/usr/share/avsystemsound");int fd=open(p,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(fd<0)return bad("audio-directory");int ok=fsync(fd);if(close(fd))ok=-1;return ok?bad("audio-directory"):0;
}

static int undo_id(int fd) {
    char link[64],actual[640],expected[640];
    snprintf(link,sizeof link,"/proc/self/fd/%d",fd);
    ssize_t n=readlink(link,actual,sizeof(actual)-1);
    if(n<0||(size_t)n>=sizeof(actual)-1)return bad("undo-descriptor");
    actual[n]=0;path(expected,sizeof expected,"/cp/cpapp-b.bin");
    if(!strcmp(actual,expected))return 0;
    path(expected,sizeof expected,"/usr/lib/appFw.so");
    if(!strcmp(actual,expected))return (int)name_count+9;
    for(unsigned i=0;i<name_count;i++){
        snprintf(expected,sizeof expected,"%s/usr/share/app/%s",root,name_files[i]);
        if(!strcmp(actual,expected))return (int)i+1;
    }
    for(unsigned i=0;i<4;i++){
        snprintf(expected,sizeof expected,"%s/usr/share/app/%s",root,icon_names[i]);
        if(!strcmp(actual,expected))return (int)name_count+1+(int)i;
    }
    return bad("undo-target");
}

/* A completed journal is inert: nothing replays it after COMMIT01 or a verified
   ROLLBK01. Journals were never removed, so the small VFAT /setting can stop
   accepting new ones (undo-create). Before a new transaction, remove completed journals except
   the newest. Unknown, RBFAIL01, truncated or malformed journals stay. */
static int undo_journal_name(const char *name) {
    static const char prefix[]="a7c2-api.undo.";size_t n=sizeof prefix-1;
    return strlen(name)==n+6&&!memcmp(name,prefix,n)&&
        strspn(name+n,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")==6;
}
static int undo_read_exact(int fd,void *out,size_t size,off_t at) {
    unsigned char *p=out;
    while(size){ssize_t n=pread(fd,p,size,at);if(n<0&&errno==EINTR)continue;if(n<=0)return -1;p+=n;size-=(size_t)n;at+=n;}
    return 0;
}
static uint64_t undo_get64(const unsigned char *p){uint64_t v=0;for(int i=7;i>=0;i--)v=v<<8|p[i];return v;}
static int undo_finished(int directory,const char *name,struct stat *st) {
    int fd=openat(directory,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC),finished=0;
    if(fd<0)return 0;
    unsigned char token[32];off_t at=8;unsigned rows=0;
    if(fstat(fd,st)||!S_ISREG(st->st_mode)||st->st_size<16||st->st_size>(off_t)UNDO_LIMIT*(32+1024*1024)+16||
       undo_read_exact(fd,token,8,0)||(memcmp(token,"A7IUNDO1",8)&&memcmp(token,"A7IUNDO2",8)))goto done;
    while(at<st->st_size){
        if(st->st_size-at<8||undo_read_exact(fd,token,8,at))goto done;
        if(!memcmp(token,"COMMIT01",8)||!memcmp(token,"ROLLBK01",8)){finished=at+8==st->st_size;goto done;}
        if(st->st_size-at<32||++rows>UNDO_LIMIT||undo_read_exact(fd,token,32,at))goto done;
        uint64_t id=undo_get64(token),keep=undo_get64(token+24);
        if(id>name_count+9||keep>1024*1024||keep>(uint64_t)(st->st_size-at-32))goto done;
        at+=32+(off_t)keep;
    }
done:close(fd);return finished;
}
static int undo_newer(const struct stat *a,const struct timespec *b) {
    return a->st_mtim.tv_sec>b->tv_sec||(a->st_mtim.tv_sec==b->tv_sec&&a->st_mtim.tv_nsec>b->tv_nsec);
}
static void undo_prune(void) {
    char p[640];path(p,sizeof p,"/setting");DIR *d=opendir(p);
    if(!d)return;
    int directory=dirfd(d),found=0,removed=0;struct timespec newest={0,0};struct dirent *e;struct stat st;
    while((e=readdir(d)))
        if(undo_journal_name(e->d_name)&&undo_finished(directory,e->d_name,&st)&&(!found||undo_newer(&st,&newest))){newest=st.st_mtim;found=1;}
    rewinddir(d);
    while(found&&(e=readdir(d)))
        if(undo_journal_name(e->d_name)&&undo_finished(directory,e->d_name,&st)&&undo_newer(&st,&newest)==0&&
           (st.st_mtim.tv_sec!=newest.tv_sec||st.st_mtim.tv_nsec!=newest.tv_nsec)&&!unlinkat(directory,e->d_name,0))removed=1;
    if(removed)fsync(directory);
    closedir(d);
}

static int undo_begin(int whole_files) {
    path(undo_path,sizeof undo_path,"/setting/a7c2-api.undo.XXXXXX");
    undo_fd=mkstemp(undo_path);
    if(undo_fd<0)return bad("undo-create");
    fcntl(undo_fd,F_SETFD,FD_CLOEXEC);
    undo_created=1;
    if(transfer(undo_fd,whole_files?"A7IUNDO2":"A7IUNDO1",8,0,1)||fsync(undo_fd)){
        /* Nothing was journaled or changed yet: do not leave an orphan behind. */
        close(undo_fd);undo_fd=-1;unlink(undo_path);undo_path[0]=0;return bad("undo-create");
    }
    if(sync_setting_dir("undo-directory","undo-sync"))return -1;
    undo_end=8;undo_active=1;return 0;
}

/* Only complete records advance the journal's logical end. */
static int undo_write_record(uint64_t header[4],unsigned char *before,size_t count) {
    const size_t header_size=4*sizeof(header[0]);
    if(transfer(undo_fd,header,header_size,undo_end,1)||
       (count&&transfer(undo_fd,before,count,undo_end+(off_t)header_size,1)))return bad("undo-write");
    undo_end+=(off_t)(header_size+count);
    return 0;
}

/* Append one before-image without flushing. Callers flush with undo_sync()
   before writing any target byte that a pending row describes. */
static int undo_append(int fd,off_t at,size_t count) {
    if(!undo_active)return 0;
    if(undo_count>=UNDO_LIMIT||at<0||count>1024*1024)return bad("undo-bound");
    int id=undo_id(fd);struct stat file;
    if(id<0)return -1;
    if(fstat(fd,&file)||!S_ISREG(file.st_mode))return bad("undo-stat");
    size_t keep=at<file.st_size?(size_t)(file.st_size-at):0;
    if(keep>count)keep=count;
    unsigned char *old=malloc(keep?keep:1);
    if(!old)return bad("undo-memory");
    if(keep&&transfer(fd,old,keep,at,0)){free(old);return -1;}
    int copy=-1,owns_fd=0;
    for(unsigned i=0;i<undo_count;i++){
        if(undo_rows[i].at>=0&&undo_rows[i].file_id==(unsigned)id&&undo_rows[i].fd>=0){copy=undo_rows[i].fd;break;}
    }
    if(copy<0){
        copy=fcntl(fd,F_DUPFD_CLOEXEC,0);
        if(copy<0){free(old);return bad("undo-descriptor");}
        owns_fd=1;
    }
    uint64_t header[4]={(uint64_t)id,(uint64_t)at,(uint64_t)file.st_size,(uint64_t)keep};
    if(undo_write_record(header,old,keep)){
        if(owns_fd)close(copy);free(old);return -1;
    }
    undo_rows[undo_count++]=(struct undo_row){copy,at,file.st_size,keep,old,(unsigned)id,owns_fd,count>keep,0};
#ifdef CAMERA_API_TEST
    const char *fail=getenv("A7C2_API_FAIL_WRITE");
    if(fail&&strtoul(fail,NULL,10)==undo_count)return bad("injected-write-failure");
#endif
    return 0;
}

static int undo_sync(void) {
    return undo_active&&fsync(undo_fd)?bad("undo-write"):0;
}

static int undo_record(int fd,off_t at,size_t count) {
    return undo_append(fd,at,count)||undo_sync()?-1:0;
}

static int readback_bytes(int fd,off_t at,const void *data,size_t size) {
    unsigned char check[4096];const unsigned char *p=data;
    while(size){size_t n=size<sizeof(check)?size:sizeof(check);if(transfer(fd,check,n,at,0)||memcmp(check,p,n))return bad("readback");size-=n;p+=n;at+=n;}
#ifdef CAMERA_API_TEST
    const char *signal_at=getenv("A7C2_API_SIGNAL_AT");
    if(signal_at&&strtoul(signal_at,NULL,10)==undo_count){raise(SIGHUP);raise(SIGTERM);}
#endif
    return 0;
}
/* Mark before attempting I/O, since a short write can still change the file. */
static int write_row(unsigned row,int fd,off_t at,const void *data,size_t size) {
    if(undo_active)undo_rows[row].attempted=1;
    return transfer(fd,(void*)data,size,at,1)?bad("write"):0;
}
/* The before-image must already be journaled and flushed. */
static int write_verified(unsigned row,int fd,off_t at,const void *data,size_t size) {
    if(write_row(row,fd,at,data,size)||fsync(fd))return bad("write");
    return readback_bytes(fd,at,data,size);
}
struct edit {off_t at;const void *data;size_t size;};
/* One journal flush covers every row; each row is still durable and read
   back before the next is written, so writers keep their persistence order. */
static int replace_ordered(int fd,const struct edit *rows,unsigned count) {
    unsigned first=undo_count;
    for(unsigned i=0;i<count;i++)if(undo_append(fd,rows[i].at,rows[i].size))return -1;
    if(undo_sync())return -1;
    for(unsigned i=0;i<count;i++)if(write_verified(first+i,fd,rows[i].at,rows[i].data,rows[i].size))return -1;
    return 0;
}
/* Only for rows that no reader can observe until a later, separately
   flushed publication step: one target flush for the whole set. */
static int replace_unpublished(int fd,const struct edit *rows,unsigned count) {
    unsigned first=undo_count;
    for(unsigned i=0;i<count;i++)if(undo_append(fd,rows[i].at,rows[i].size))return -1;
    if(undo_sync())return -1;
    for(unsigned i=0;i<count;i++)if(write_row(first+i,fd,rows[i].at,rows[i].data,rows[i].size))return -1;
    if(fsync(fd))return bad("write");
    for(unsigned i=0;i<count;i++)if(readback_bytes(fd,rows[i].at,rows[i].data,rows[i].size))return -1;
    return 0;
}
static int undo_snapshot_file(unsigned id) {
    if(!undo_active||undo_count>=UNDO_LIMIT)return bad("undo-bound");
    char p[640];if(undo_file_path(id,p,sizeof p))return -1;
    int fd=open(p,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);struct stat file;off_t size=-1;
    if(fd>=0){if(fstat(fd,&file)||!S_ISREG(file.st_mode)||file.st_size<0||file.st_size>51200){close(fd);return bad("undo-stat");}size=file.st_size;}
    else if(errno!=ENOENT)return bad("undo-open");
    size_t count=size<0?0:(size_t)size;unsigned char *before=malloc(count?count:1);
    if(!before){if(fd>=0)close(fd);return bad("undo-memory");}
    int failed=count&&transfer(fd,before,count,0,0);if(fd>=0)close(fd);
    uint64_t header[4]={id,UINT64_MAX,size<0?UINT64_MAX:(uint64_t)size,count};
    if(failed||undo_write_record(header,before,count)||undo_sync()){free(before);return bad("undo-write");}
    undo_rows[undo_count++]=(struct undo_row){-1,-1,size,count,before,id,0,0,0};
#ifdef CAMERA_API_TEST
    const char *fail=getenv("A7C2_API_FAIL_WRITE");
    if(fail&&strtoul(fail,NULL,10)==undo_count)return bad("injected-write-failure");
#endif
    return 0;
}
static int undo_replace_file(unsigned id,const unsigned char *data,size_t size,int restoring) {
    char p[640],temporary[680];if(undo_file_path(id,p,sizeof p))return -1;
    snprintf(temporary,sizeof temporary,"%s.a7c2-%s",p,restoring?"undo":"new");
    int fd=open(temporary,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0644);if(fd<0)return bad("audio-stage");
    int result=-1,renamed=0;
    if(transfer(fd,(void*)data,size,0,1)||fsync(fd)){bad("audio-write");goto done;}
    unsigned char check[1024];
    for(size_t at=0;at<size;){size_t n=size-at;if(n>sizeof check)n=sizeof check;
        if(transfer(fd,check,n,(off_t)at,0)||memcmp(check,data+at,n)){bad("audio-readback");goto done;}at+=n;}
    if(close(fd)){fd=-1;bad("audio-close");goto done;}
    fd=-1;
    if(!restoring&&undo_active)undo_rows[undo_count-1].attempted=1;
    if(rename(temporary,p)){bad("audio-rename");goto done;}
    renamed=1;
    if(undo_sync_audio())goto done;
#ifdef CAMERA_API_TEST
    if(!restoring){const char *signal_at=getenv("A7C2_API_SIGNAL_AT");
        if(signal_at&&strtoul(signal_at,NULL,10)==undo_count){raise(SIGHUP);raise(SIGTERM);}}
#endif
    result=0;
done:if(fd>=0)close(fd);if(result&&!renamed)unlink(temporary);return result;
}

static int undo_mark(const char *marker) {
    struct stat s;
    if(undo_fd<0||fstat(undo_fd,&s)||s.st_size<undo_end)return bad("undo-finish");
    /* A short record can leave bytes past the end of the terminal marker. */
    if(s.st_size>undo_end+8&&ftruncate(undo_fd,undo_end))return bad("undo-finish");
    if(transfer(undo_fd,(void*)marker,8,undo_end,1)||fsync(undo_fd))
        return bad("undo-finish");
    return 0;
}

static int undo_commit(void) {
    undo_commit_attempted=1;
    return undo_mark("COMMIT01");
}

static int undo_abort(void) {
    /* A failed commit sync may already have persisted COMMIT01. Invalidate it
       durably before changing any committed target bytes during rollback. */
    if(undo_commit_attempted&&undo_mark("RBFAIL01"))return bad("rollback-incomplete");
    int failed=0;
    /* A later row can disarm a pointer to an earlier row's data. Finish
       restoring and verifying it before truncating or re-publishing data. */
    for(unsigned i=undo_count;i&&!failed;){
        --i;
        struct undo_row *r=&undo_rows[i];
        if(!r->attempted)continue;
        if(r->at<0){
            char p[640];if(undo_file_path(r->file_id,p,sizeof p))failed=1;
            else if(r->size<0){if(unlink(p)&&errno!=ENOENT)failed=1;if(undo_sync_audio())failed=1;}
            else if(undo_replace_file(r->file_id,r->before,r->count,1))failed=1;
            continue;
        }
        struct stat s;
        if(fstat(r->fd,&s)){failed=1;break;}
        off_t size=r->extended?r->size:s.st_size;
        if(s.st_size<r->size||(r->count&&transfer(r->fd,r->before,r->count,r->at,1))){
            failed=1;break;
        }
        /* Batched pointer rows were captured before the file grew. Only
           the row that appended bytes may remove that tail on rollback. */
        if(r->extended&&s.st_size!=size){
            int tr;do{tr=ftruncate(r->fd,size);}while(tr&&errno==EINTR);
            if(tr){failed=1;break;}
        }
        if(fsync(r->fd)){failed=1;break;}
        unsigned char check[1024];
        for(size_t at=0;at<r->count&&!failed;){
            size_t n=r->count-at;if(n>sizeof check)n=sizeof check;
            if(transfer(r->fd,check,n,r->at+(off_t)at,0)||memcmp(check,r->before+at,n))failed=1;
            at+=n;
        }
        if(fstat(r->fd,&s)||s.st_size!=size)failed=1;
    }
    if(undo_mark(failed?"RBFAIL01":"ROLLBK01"))failed=1;
    undo_rolled_back=!failed;
    return failed?bad("rollback-incomplete"):0;
}

static void undo_close(void) {
    for(unsigned i=0;i<undo_count;i++){
        if(undo_rows[i].owns_fd&&undo_rows[i].fd>=0){close(undo_rows[i].fd);}
        undo_rows[i].fd=-1;undo_rows[i].owns_fd=0;
        free(undo_rows[i].before);undo_rows[i].before=NULL;
    }
    undo_count=0;
    if(undo_fd>=0){close(undo_fd);undo_fd=-1;}
    undo_active=0;
}
