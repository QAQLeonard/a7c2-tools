/* Existing C2 records only. The wire carries artwork, never device offsets. */
#ifndef LOOK_SLOT_COUNT
#define LOOK_SLOT_COUNT 6
#endif
#define I_PACKET_MAX 4253U
#define I_MASK_BYTES 846U
#if API_MENU_ICONS
#define I_MAX_FILE (16U*1024U*1024U)
#define I_MAX_APPEND (64U*1024U)
struct icon_bank {
    unsigned char *before,*after;size_t size,length;
    dev_t device;ino_t inode;unsigned windows[3],count;
    unsigned char window_after[3][8];
};
static struct icon_bank icon_banks[4];
static const unsigned char *icon_masks;
static unsigned icon_growth;

static unsigned i_u16(const unsigned char *p){return (unsigned)p[0]|(unsigned)p[1]<<8;}

static int icon_unwrap(const unsigned char **data,size_t *size) {
    if(*size<8||memcmp(*data,"A7ICLK02",8))return 0;
    if(*size<16+1324+I_MASK_BYTES)return bad("icon-packet-size");
    unsigned n=get32(*data+8),m=get32(*data+12);
    if((n!=1324&&n!=1328&&n!=3387&&n!=3391)||m!=I_MASK_BYTES||*size!=16U+n+m)return bad("icon-packet-size");
    icon_masks=*data+16+n;unsigned a=0,b=0;
    for(unsigned i=0;i<494;i++)a|=icon_masks[i];
    for(unsigned i=494;i<I_MASK_BYTES;i++)b|=icon_masks[i];
    if(!a||!b)return bad("icon-empty");
    *data+=16;*size=n;return 1;
}

static int i_decode(const unsigned char *p,size_t size,unsigned char *out,unsigned n) {
    static const unsigned lengths[]={3,4,5,6,7,8,9,10,11,12,13,14,15,16,32,64};
    size_t at=0;unsigned base=0;
    while(base<n){
        unsigned wanted=n-base;if(wanted>4096)wanted=4096;
        if(at>=size||p[at++]!=0xf0)return bad("icon-codec");
        unsigned used=0;int done=0;
        while(!done){
            if(at>=size)return bad("icon-codec");unsigned flags=p[at++];
            for(unsigned bit=0;bit<8;bit++){
                if(flags&(1U<<bit)){
                    if(size-at<2)return bad("icon-codec");
                    unsigned a=p[at++],b=p[at++];
                    if(!a&&!b){done=1;break;}
                    unsigned distance=((a&15)<<8)|b,count=lengths[a>>4];
                    if(!distance||distance>used||count>wanted-used)return bad("icon-codec");
                    for(unsigned j=0;j<count;j++){out[base+used]=out[base+used-distance];used++;}
                }else{
                    if(at>=size||used>=wanted)return bad("icon-codec");out[base+used++]=p[at++];
                }
            }
        }
        if(used!=wanted)return bad("icon-codec");base+=wanted;
    }
    return at==size?0:bad("icon-codec-tail");
}

/* Literal F0 is intentionally simple and bounded; native decoding is lossless. */
static size_t i_encode(const unsigned char *raw,unsigned n,unsigned char *out) {
    size_t at=0;
    for(unsigned base=0;base<n;){
        unsigned count=n-base;if(count>4096)count=4096;out[at++]=0xf0;
        unsigned pos=0;
        while(pos<count){
            unsigned take=count-pos;if(take>8)take=8;
            out[at++]=(take<8)?(unsigned char)(1U<<take):0;
            memcpy(out+at,raw+base+pos,take);at+=take;pos+=take;
            if(take<8){out[at++]=0;out[at++]=0;}
        }
        if(!(count%8)){out[at++]=1;out[at++]=0;out[at++]=0;}
        base+=count;
    }
    return at;
}

static void i_paint(unsigned char *raw,int compact,int selected) {
    unsigned width=compact?22:26,height=compact?16:19,stride=compact?64:80;
    unsigned ox=compact?22:27,oy=compact?8:10;
    const unsigned char *mask=icon_masks+(compact?494:0);
    unsigned palette[3];
    if(compact){palette[0]=10;palette[1]=selected?5:10;palette[2]=selected?1:10;}
    else{palette[0]=selected?13:15;palette[1]=selected?6:15;palette[2]=selected?3:15;}
    for(unsigned y=0;y<height;y++)for(unsigned x=0;x<width;x++){
        unsigned outline=0;
        for(int dy=-1;dy<=1;dy++)for(int dx=-1;dx<=1;dx++){
            int xx=(int)x+dx,yy=(int)y+dy;
            if(xx>=0&&yy>=0&&(unsigned)xx<width&&(unsigned)yy<height&&mask[yy*width+xx]>outline)
                outline=mask[yy*width+xx];
        }
        unsigned white=(mask[y*width+x]+8)/17,alpha=(outline+8)/17;
        unsigned word=(((white*palette[0]+7)/15)<<12)|(((white*palette[1]+7)/15)<<8)|
                      (((white*palette[2]+7)/15)<<4)|(alpha>white?alpha:white);
        size_t at=((y+oy)*stride+x+ox)*2;raw[at]=(unsigned char)word;raw[at+1]=(unsigned char)(word>>8);
    }
}

static int i_one(unsigned bank,unsigned slot) {
    if(slot<1||slot>LOOK_SLOT_COUNT)return bad("icon-slot");
    struct icon_bank *v=&icon_banks[bank];unsigned group=bank&1;
    char p[640];snprintf(p,sizeof p,"%s/usr/share/app/%s",root,icon_names[bank]);
    int fd=open(p,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);struct stat st;
    if(fd<0)return bad("icon-open");
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<16||st.st_size>I_MAX_FILE){close(fd);return bad("icon-file-size");}
    v->size=v->length=(size_t)st.st_size;v->device=st.st_dev;v->inode=st.st_ino;
    v->before=malloc(v->size);
    if(!v->before){close(fd);return bad("icon-memory");}
    if(transfer(fd,v->before,v->size,0,0)){close(fd);return -1;}close(fd);
    const unsigned char *source=v->before;
    unsigned descriptor=get32(source+12),count=descriptor&8191,base=16+((descriptor>>11)&0x7ffc);
    if(memcmp(source,"uxd\7\0\0\0\0",8)||i_u16(source+8)!=8||i_u16(source+10)!=group||
       descriptor!=(count|(((count+1)&~1U)<<12))||base>v->size||16U+2U*count>v->size)
        return bad("icon-bank-layout");
    unsigned indices[3],selected[3],compact[3],families;
    if(!group){families=3;
        if(slot<=6){indices[0]=0x6c5+slot-1;indices[1]=0x8ef+13*(slot-1);indices[2]=0x181a+13*(slot-1);}
        else{unsigned first=0x1ea4+3*(slot-7);indices[0]=first;indices[1]=first+1;indices[2]=first+2;}
        selected[0]=0;selected[1]=selected[2]=1;compact[0]=compact[1]=0;compact[2]=1;
    }else{families=1;indices[0]=slot<=6?0x13a3+slot-1:0x1ec8+slot-7;selected[0]=0;compact[0]=1;}
    for(unsigned i=0;i<families;i++){
        unsigned index=indices[i];if(index>=count)return bad("icon-record");
        unsigned pointer=i_u16(source+16+2*index);
        size_t at=(size_t)base+4U*pointer;
        if(pointer==65535||at>v->size||v->size-at<20)return bad("icon-record");
        unsigned width=compact[i]?58:70,height=compact[i]?30:35;
        if(get32(source+at)!=0x1a000000U+group*8192U+index||get32(source+at+4)!=0xc0000000U||
           i_u16(source+at+8)!=width||i_u16(source+at+10)!=height)return bad("icon-record-layout");
        unsigned size=get32(source+at+12),offset=get32(source+at+16);
        size_t start=at+4U+(size_t)offset;unsigned decoded=compact[i]?3840:5600;
        if(start<at+20||start>v->size||size>v->size-start||!size||size>decoded*2U)return bad("icon-payload-layout");
        unsigned char raw[5600],old[5600],encoded[11200];
        if(i_decode(source+start,size,raw,decoded))return -1;
        memcpy(old,raw,decoded);i_paint(raw,compact[i],selected[i]);
        if(!memcmp(old,raw,decoded))continue;
        if(!v->after){
            v->after=malloc(I_MAX_APPEND);
            if(!v->after)return bad("icon-memory");
        }
        size_t n=i_encode(raw,decoded,encoded);
        size_t pad=(4-(v->length%4))%4;
        if(v->length+pad+n+4>v->size+I_MAX_APPEND||v->length+pad+n+4>I_MAX_FILE)return bad("icon-growth");
        while(pad--){v->after[v->length-v->size]=0;v->length++;}
        put32(v->window_after[v->count],(uint32_t)n);put32(v->window_after[v->count]+4,(uint32_t)(v->length-at-4));
        memcpy(v->after+v->length-v->size,encoded,n);v->length+=n;v->windows[v->count++]=(unsigned)at+12;
    }
    if(!v->count){
        free(v->before);v->before=NULL;
        return 0;
    }
    size_t tail=(4-(v->length%4))%4;
    if(v->length+tail>v->size+I_MAX_APPEND||v->length+tail>I_MAX_FILE)return bad("icon-growth");
    while(tail--){v->after[v->length-v->size]=0;v->length++;}
    icon_growth+=(unsigned)(v->length-v->size);return 0;
}

static int icons_prepare(unsigned slot) {
    if(!icon_masks)return 0;
    for(unsigned i=0;i<4;i++)if(i_one(i,slot))return -1;
    return 0;
}

static int icons_publish(void) {
    if(!icon_masks)return 0;
    for(unsigned i=0;i<4;i++){
        struct icon_bank *v=&icon_banks[i];if(v->length==v->size&&!v->count)continue;
        char p[640];snprintf(p,sizeof p,"%s/usr/share/app/%s",root,icon_names[i]);
        enum {CHUNK=64*1024};
        int fd=open(p,O_RDWR|O_NOFOLLOW|O_CLOEXEC);struct stat st;int result=-1;
        if(fd<0)return bad("icon-publish-open");
        unsigned char *check=malloc(2*CHUNK),*expected=check?check+CHUNK:NULL;
        if(!check){bad("memory");goto done;}
        if(fstat(fd,&st)||st.st_dev!=v->device||st.st_ino!=v->inode||st.st_size!=(off_t)v->size){bad("icon-source-changed");goto done;}
        for(size_t at=0;at<v->size;){
            size_t n=v->size-at;if(n>CHUNK)n=CHUNK;
            if(transfer(fd,check,n,(off_t)at,0)||memcmp(check,v->before+at,n)){bad("icon-source-changed");goto done;}at+=n;
        }
        /* Appended artwork stays durable before any window that points at it. */
        struct edit rows[4];unsigned count=0;
        if(v->length>v->size)rows[count++]=(struct edit){(off_t)v->size,v->after,v->length-v->size};
        for(unsigned j=0;j<v->count;j++)rows[count++]=(struct edit){v->windows[j],v->window_after[j],8};
        if(replace_ordered(fd,rows,count))goto done;
        for(size_t at=0;at<v->length;){
            size_t n=v->length-at;if(n>CHUNK)n=CHUNK;
            if(at<v->size&&n>v->size-at)n=v->size-at;
            memcpy(expected,at<v->size?v->before+at:v->after+at-v->size,n);
            for(unsigned j=0;j<v->count;j++)for(unsigned k=0;k<8;k++){
                size_t field=(size_t)v->windows[j]+k;
                if(field>=at&&field-at<n)expected[field-at]=v->window_after[j][k];
            }
            if(transfer(fd,check,n,(off_t)at,0)||memcmp(check,expected,n)){bad("icon-readback");goto done;}at+=n;
        }
        result=0;
done:free(check);if(close(fd)&&!result)result=bad("icon-close");if(result)return result;
    }
    return 0;
}

static void icons_close(void){
    for(unsigned i=0;i<4;i++){
        free(icon_banks[i].before);icon_banks[i].before=NULL;
        free(icon_banks[i].after);icon_banks[i].after=NULL;
        icon_banks[i].size=icon_banks[i].length=0;icon_banks[i].count=0;
    }
    icon_growth=0;icon_masks=NULL;
}
#else
static const unsigned char *icon_masks;
static unsigned icon_growth;
static int icon_unwrap(const unsigned char **data,size_t *size){
    return *size>=8&&!memcmp(*data,"A7ICLK02",8)?bad("icon-api-unavailable"):0;
}
static int icons_prepare(unsigned slot){(void)slot;return 0;}
static int icons_publish(void){return 0;}
static void icons_close(void){}
#endif
