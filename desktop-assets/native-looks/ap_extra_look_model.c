/* Seventh-look model component. Native field operations and journal ownership
 * remain with appFw. Its AP integration keeps the original model arrays.
 */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed int i32;
typedef unsigned long uptr;

#ifndef A7LOOK_CUSTOM_SLOTS
#define A7LOOK_CUSTOM_SLOTS 7
#endif
#ifndef A7LOOK_NATIVE_ENUMS
#define A7LOOK_NATIVE_ENUMS 0
#endif
#if A7LOOK_CUSTOM_SLOTS == 7
#define FAMILY(f) (f)
#define EXTRA_INDEX(f) 0
#else
#define FAMILY(f) ((f)%FAMILIES)
#define EXTRA_INDEX(f) ((f)/FAMILIES)
#endif
enum { FAMILIES=11, EXTRA_ITEMS=A7LOOK_CUSTOM_SLOTS-6,
       FIELDS=FAMILIES*EXTRA_ITEMS, ORIGINAL_ITEMS=18,
       MENU_ITEMS=19+EXTRA_ITEMS,
       SCENE_DESCRIPTOR_OFFSET=(FIELDS*4+15)&~15,
       ORIGINAL_ATTRIBUTES=0x379d, UNDEFINED_ATTRIBUTE=0x379e,
       TOTAL_ATTRIBUTES=ORIGINAL_ATTRIBUTES+FIELDS+1,
       SETTING_COUNT=13, SETTING_WORDS=0x2074/4 };

struct NativeUpdate {
    u32 *value;
    void *descriptor;
    u32 attribute;
    u8 dirty, linked_dirty;
    u8 padding[2];
    u64 context;
};
struct BackupField {
    u64 attribute;
    u32 kind, key, flags, padding;
    u32 *shadow;
};
struct NativeFlags {
    u8 *flag;
    u32 count, padding;
    u8 *items[12];
};
struct CurrentLookFlags {
    u8 *flag;
    u32 count, padding;
    u8 *items[MENU_ITEMS];
};
struct ExclusionRow {
    u32 attribute,padding;
    uptr first,last,capacity;
};
struct ExclusionRange {void *first,*last;};
#if A7LOOK_NATIVE_ENUMS
struct EnumNode {
    struct EnumNode *next;
    u32 value,token;
};
struct EnumMap {
    void *buckets;
    u64 bucket_count;
    struct EnumNode *first;
    u64 count;
    u32 load_factor,padding;
    u64 next_resize;
    void *single_bucket;
};
struct EnumRow {
    u32 attribute,padding;
    struct EnumMap values;
};
struct EnumPair {u32 value,token;};
_Static_assert(sizeof(struct EnumMap)==56,"Native enum map layout");
_Static_assert(sizeof(struct EnumRow)==64,"Native enum registry row layout");
static const u64 enum_sources[22][2]={
    {0x554f460,0x5d94388},
    {0x5554bc0,0x5db0028},
    {0x5558040,0x5dbe8a8},
    {0x555b090,0x5dcca30},
    {0x5569340,0x5e16748},
    {0x5569360,0x5e167f8},
    {0x5569380,0x5e168a8},
    {0x55693a0,0x5e16958},
    {0x55693c0,0x5e16a08},
    {0x55693e0,0x5e16ab8},
    {0x5569400,0x5e16b68},
    {0x5569420,0x5e16c18},
    {0x5569440,0x5e16cc8},
    {0x5569460,0x5e16d78},
    {0x556acb0,0x5e2a9f0},
    {0x556ace0,0x5e2ab00},
    {0x556ad10,0x5e2ac10},
    {0x556ad40,0x5e2ad20},
    {0x556ad70,0x5e2ae30},
    {0x556ada0,0x5e2af40},
    {0x556adc0,0x5e2aff0},
    {0x556ade0,0x5e2b0a0}
};
#endif
struct ModeCodecRow {
    u32 key,padding,attribute,count;
    u64 width,flags;
    const void *source;
    void *destination;
    u64 stride;
};
_Static_assert(sizeof(struct NativeUpdate)==32,"Native update layout");
_Static_assert(sizeof(struct BackupField)==32,"Native registration layout");
_Static_assert(sizeof(struct ExclusionRow)==32,"Native exclusion input layout");
_Static_assert(sizeof(struct ModeCodecRow)==56,"Native mode codec input layout");

static const u32 descriptor_getters[FAMILIES]={
    0x287ee24,0x287ee4c,0x287ee74,0x287ee9c,0x287eec4,
    0x287eeec,0x287ef14,0x287ef3c,0x287ef64,0x287ef8c,0x287efb4};
static const u32 updates[FAMILIES]={
    0x2c80cd8,0x2c80cd8,0x2c80cd8,0x2c8288c,0x2c8323c,
    0x2c83bec,0x2c8459c,0x2c84f4c,0x2c858fc,0x2c862ac,0x2c86c5c};
static const u32 finishes[FAMILIES]={
    0x2614b98,0x2614b98,0x2614b98,0x2614e00,0x2615060,
    0x26152c0,0x2615520,0x2615780,0x26159e0,0x2615c40,0x2615ea0};
static const u32 kinds[FAMILIES]={3,4,4,0,0,0,0,0,0,0,0};

static struct {
    uptr base;
    u64 operations[TOTAL_ATTRIBUTES][6];
    u64 notices[TOTAL_ATTRIBUTES][6];
    struct NativeFlags *flag_table[TOTAL_ATTRIBUTES];
    struct NativeFlags flags[FIELDS];
    /* The native Current Look descriptor ends immediately before the next
     * value. Keep its original nineteen option bytes and main byte in place;
     * only option19 has separately owned storage. */
    struct CurrentLookFlags current_look_flags;
    u8 current_look_extra_flag[EXTRA_ITEMS];
    u8 current_look_bitmap[MENU_ITEMS];
    u64 current_look_range[3];
    u32 journal_formats[TOTAL_ATTRIBUTES][4];
    char journal_names[FIELDS][40];
    u64 journal_count;
    u32 values[FIELDS];
    u8 descriptors[FIELDS][40];
    u32 snapshots[FIELDS];
    u32 setting_shadow[SETTING_COUNT][SETTING_WORDS];
    struct BackupField live[FIELDS], setting[FIELDS];
    /* Original native initializer supplies 1106 rows (1100 distinct keys).
     * Keep that input order, including duplicates, then append the nine
     * shared custom-look rules. The original C++ constructor deep-copies
     * their condition trees before its temporary inputs are destroyed. */
    struct ExclusionRow exclusion_rows[1106+9*EXTRA_ITEMS];
    struct NativeFlags undefined_flags;
    u8 undefined_flag;
    char undefined_name[24];
    u64 range_fields[FIELDS][3];
    /* Two existing full-setting owners: current8894a78 and deferred88bad88.
     * These extra fields follow those exact native snapshots, with no
     * address registry and no copy into adjacent native object memory. */
    u32 full_shadow[2][FIELDS];
    /* Native alternate snapshot88c69e0 has its own6114-byte layout and
     * producer3904c. It must not alias the two BC50-byte full snapshots. */
    u32 alternate_shadow[FIELDS];
    struct ModeCodecRow codec_fields[FIELDS];
    u32 temporary_setting[SETTING_COUNT][FIELDS];
    /* Original19 menu records include the hidden raw16 item. Retain their
     * relocated fields and add one declared record for raw19. */
    u64 menu_items[MENU_ITEMS*184/8];
    u64 menu_item_pair[2*EXTRA_ITEMS];
    u32 menu_reverse_pair[2*EXTRA_ITEMS], menu_alias_pair[2*EXTRA_ITEMS];
#if A7LOOK_NATIVE_ENUMS
    struct EnumRow enum_rows[2135+EXTRA_ITEMS];
    struct EnumPair current_look_enums[MENU_ITEMS];
    u32 enum_ranges[0xc9b][3];
    uptr enum_vectors[22][0x3fb9-0x3e0d+1];
#endif
} model;

static u32 attribute(u32 family) {
    /* Native UI and setting resolvers retain 0x379e for "undefined". */
    return ORIGINAL_ATTRIBUTES+family+(family!=0);
}
static void *undefined_pointer(void){return (void*)0;}
static u32 undefined_zero(void){return 0;}
static void undefined_noop(void){}
static void undefined_write(const u32 *value){(void)value;}
static void undefined_store(u32 value){(void)value;}
static u32 a7look_model_current_look_option19(void) {
    u64 lock;
    ((void(*)(void*))(model.base+0x2e06cc0))(&lock);
    u32 result=model.current_look_extra_flag[0];
    ((void(*)(void*))(model.base+0x2e068cc))(&lock);
    return result;
}
#if A7LOOK_CUSTOM_SLOTS > 7
static u32 current_look_extra_option(u32 extra) {
    u64 lock;
    ((void(*)(void*))(model.base+0x2e06cc0))(&lock);
    u32 result=model.current_look_extra_flag[extra];
    ((void(*)(void*))(model.base+0x2e068cc))(&lock);
    return result;
}
#define A7LOOK_SLOT(N) static u32 extra_option##N(void){return current_look_extra_option(N);}
#include "ap_extra_look_fields.h"
#undef A7LOOK_SLOT
__attribute__((visibility("default")))
void *a7look_model_current_look_callback_at(u32 extra) {
#define A7LOOK_SLOT(N) if(extra==N)return (void*)extra_option##N;
#include "ap_extra_look_fields.h"
#undef A7LOOK_SLOT
    return (void*)0;
}
#endif
static u32 stride(u32 family) {return FAMILY(family)<3?40:24;}
static u8 *extra(u32 family) {
    return model.descriptors[family];
}
static void copy(void *to,const void *from,u32 size) {
    volatile u8 *d=to;const volatile u8 *s=from;
    while(size>=8) {
        *(volatile u64*)d=*(const volatile u64*)s;
        d+=8;s+=8;size-=8;
    }
    while(size--)*d++=*s++;
}
static void *snapshot(u32 family) {
    model.snapshots[family]=*(u32*)extra(family);
    return &model.snapshots[family];
}
static void restore_snapshot(u32 family) {
    u32 value=FAMILY(family)?model.snapshots[family]:0;
    *(u32*)extra(family)=value;
    model.values[family]=value;
}
static void bind(u32 family) {
    *(u32**)(extra(family)+8)=(u32*)extra(family);
}
static u32 notice_staged(u32 family) {return *(u32*)(extra(family)+16);}
static u32 notice_active(u32 family) {return *(u32*)extra(family);}
static u32 notice_value(u32 family) {return model.values[family];}
static void notice_set_active(u32 family,u32 value) {
    *(u32*)extra(family)=value;
    /* The two native enum notice stores update both representations. */
    if(FAMILY(family)==1 || FAMILY(family)==2)model.values[family]=value;
}
static void notice_set_value(u32 family,u32 value) {
    model.values[family]=value;
    if(FAMILY(family)==1 || FAMILY(family)==2)*(u32*)extra(family)=value;
}
static void set(u32 family,const u32 *value) {
    uptr base=model.base;u64 context[2],lock;
    ((void(*)(void*))(base+0x178f950))(context);
    ((void(*)(void*))(base+0x2e06cc0))(&lock);
    *(u32*)(extra(family)+16)=FAMILY(family)?*value:0;
    struct NativeUpdate update={
        &model.values[family],extra(family),
        attribute(family),0,0,{0,0},context[1]};
    ((void(*)(void*,u32))(base+updates[FAMILY(family)]))(&update,FAMILY(family)?*value:0);
    ((void(*)(void*))(base+finishes[FAMILY(family)]))(&update);
    ((void(*)(void*))(base+0x2e068cc))(&lock);
    ((void(*)(void*))(base+0x178f974))(context);
    ((void(*)(u32))(base+0x2506218))(0x14e9+FAMILY(family)*18);
}

#define FIELD(N) \
static void *take##N(void){return snapshot(N);} \
static void put##N(void){restore_snapshot(N);} \
static void *current##N(void){return extra(N);} \
static void write##N(const u32 *v){set(N,v);} \
static void bind##N(void){bind(N);} \
static u32 staged##N(void){return notice_staged(N);} \
static u32 active##N(void){return notice_active(N);} \
static u32 value##N(void){return notice_value(N);} \
static void set_active##N(u32 v){notice_set_active(N,v);} \
static void set_value##N(u32 v){notice_set_value(N,v);}
#define A7LOOK_FIELD(N) FIELD(N)
#include "ap_extra_look_fields.h"
#undef A7LOOK_FIELD

#define OPERATIONS(N) \
model.operations[attribute(N)][0]=(uptr)take##N; \
model.operations[attribute(N)][1]=(uptr)put##N; \
model.operations[attribute(N)][2]=(uptr)current##N; \
model.operations[attribute(N)][3]=base+0x2ac2c5c; \
model.operations[attribute(N)][4]=(uptr)write##N; \
model.operations[attribute(N)][5]=(uptr)bind##N; \
model.notices[attribute(N)][1]=(uptr)staged##N; \
model.notices[attribute(N)][2]=(uptr)set_active##N; \
model.notices[attribute(N)][3]=(uptr)set_value##N; \
model.notices[attribute(N)][4]=(uptr)active##N; \
model.notices[attribute(N)][5]=(uptr)value##N;

__attribute__((visibility("default")))
void a7look_model_init(uptr base,const u32 *live_keys,const u32 *setting_keys) {
    model.base=base;
#if A7LOOK_NATIVE_ENUMS
    copy(model.enum_ranges,(void*)(base+0x421f1f8),sizeof(model.enum_ranges));
    model.enum_ranges[0x5f5][1]=0x3fb9;
    for(u32 n=0;n<22;n++) {
        copy(model.enum_vectors[n],(void*)(base+enum_sources[n][1]),20*sizeof(uptr));
        for(u32 extra=0;extra<EXTRA_ITEMS;extra++)
            model.enum_vectors[n][0x3fb9-extra-0x3e0d]=model.enum_vectors[n][12];
    }
#endif
    copy(model.operations,(void*)(base+0x571a560),ORIGINAL_ATTRIBUTES*48);
    copy(model.notices,(void*)(base+0x5584c38),ORIGINAL_ATTRIBUTES*48);
    copy(model.flag_table,(void*)(base+0x562c050),ORIGINAL_ATTRIBUTES*8);
    const struct CurrentLookFlags *current=(const void*)model.flag_table[0x66b];
    model.current_look_flags.flag=current->flag;
    model.current_look_flags.count=MENU_ITEMS;
    for(u32 n=0;n<19;n++)model.current_look_flags.items[n]=current->items[n];
    for(u32 n=0;n<EXTRA_ITEMS;n++)model.current_look_flags.items[19+n]=&model.current_look_extra_flag[n];
    model.flag_table[0x66b]=(void*)&model.current_look_flags;
    copy(model.current_look_range,(void*)(base+0x56c4118+24*0x66b),24);
    copy(model.current_look_bitmap,(void*)model.current_look_range[1],19);
    for(u32 n=0;n<EXTRA_ITEMS;n++)model.current_look_bitmap[19+n]=1;
    model.current_look_range[1]=(uptr)model.current_look_bitmap;
    model.current_look_range[2]=MENU_ITEMS;
    copy(model.journal_formats,(void*)(base+0x502ba98),ORIGINAL_ATTRIBUTES*16);
    model.journal_count=TOTAL_ATTRIBUTES;
    /* Keep the pre-existing undefined value unbound as the namespace grows.
     * Enumerators may visit its reserved position; it has no value or field
     * size and never appears in native live/settings registrations. */
    u64 *none=model.operations[UNDEFINED_ATTRIBUTE];
    none[0]=(uptr)undefined_pointer;none[1]=(uptr)undefined_noop;
    none[2]=(uptr)undefined_pointer;none[3]=(uptr)undefined_zero;
    none[4]=(uptr)undefined_write;none[5]=(uptr)undefined_noop;
    none=model.notices[UNDEFINED_ATTRIBUTE];
    none[0]=(uptr)undefined_zero;none[1]=(uptr)undefined_zero;
    none[2]=(uptr)undefined_store;none[3]=(uptr)undefined_store;
    none[4]=(uptr)undefined_zero;none[5]=(uptr)undefined_zero;
    model.undefined_flags.flag=&model.undefined_flag;
    model.flag_table[UNDEFINED_ATTRIBUTE]=&model.undefined_flags;
    copy(model.undefined_name,"undefined_attribute",20);
    u32 *undefined_format=model.journal_formats[UNDEFINED_ATTRIBUTE];
    undefined_format[0]=0;undefined_format[1]=UNDEFINED_ATTRIBUTE;
    undefined_format[2]=20;
    undefined_format[3]=(u32)((uptr)model.undefined_name-(base+0x5063468));
    for(u32 f=0;f<FIELDS;f++) {
        u32 template_attribute=0x14f3+18*FAMILY(f);
        u32 assigned=attribute(f);
        copy(model.range_fields[f],(void*)(base+0x56c4118+24*template_attribute),24);
        u32 *format=model.journal_formats[assigned];
        copy(format,model.journal_formats[template_attribute],16);
        const char *name=(const char*)(base+0x5063468+format[3]);
        copy(model.journal_names[f],name,format[2]);
        model.journal_names[f][format[2]-3]='0'+(18+EXTRA_INDEX(f))/10;
        model.journal_names[f][format[2]-2]='0'+(18+EXTRA_INDEX(f))%10;
        format[1]=assigned;
        format[3]=(u32)((uptr)model.journal_names[f]-(base+0x5063468));
        model.notices[assigned][0]=model.notices[template_attribute][0];
        const struct NativeFlags *old=model.flag_table[template_attribute];
        struct NativeFlags *notice_flags=&model.flags[f];
        /* Native inhibition flags are bytes of this same descriptor. Keep
         * the SDK descriptor readers and the native flag API on one state. */
        notice_flags->flag=extra(f)+20;notice_flags->count=old->count;
        for(u32 n=0;n<old->count;n++) {
            notice_flags->items[n]=extra(f)+21+n;
        }
        model.flag_table[assigned]=notice_flags;
        u8 *info=((u8*(*)(void))(base+descriptor_getters[FAMILY(f)]))();
        copy(extra(f),info+10*stride(f),stride(f));
        *(u32*)extra(f)=0;*(u32*)(extra(f)+16)=0;model.values[f]=0;bind(f);
        u32 flags=FAMILY(f)<3?0x10000:0x40000;
        /* Native live Backup fields belong to the current full snapshot.
         * Use that same owner for cold read, staged updates and full apply. */
        model.live[f]=(struct BackupField){assigned,kinds[FAMILY(f)],live_keys[f],flags,0,&model.full_shadow[0][f]};
        model.setting[f]=(struct BackupField){assigned,kinds[FAMILY(f)],setting_keys[f],flags,0,&model.setting_shadow[0][f]};
        copy(&model.codec_fields[f],(void*)(base+0x4bc7878+56*FAMILY(f)),56);
        model.codec_fields[f].key=live_keys[f];
        model.codec_fields[f].attribute=assigned;
        model.codec_fields[f].count=1;
        model.codec_fields[f].source=(void*)0;
        model.codec_fields[f].destination=(void*)0;
        model.codec_fields[f].stride=4;
    }
#define A7LOOK_FIELD(N) OPERATIONS(N)
#include "ap_extra_look_fields.h"
#undef A7LOOK_FIELD
    copy(model.menu_items,(void*)(base+0x5998e48),19*184);
#if A7LOOK_CUSTOM_SLOTS == 7
    u8 *item=(u8*)model.menu_items+19*184;
    copy(item,(u8*)model.menu_items+12*184,184);
    *(u32*)(item+0)=0x1532;*(u32*)(item+4)=0x1532;
    *(u32*)(item+8)=0x0200ab32;
    *(u32*)(item+0x48)=0x02001ea4;
    *(u32*)(item+0x4c)=0x02001ea5;
    *(u32*)(item+0x60)=19;
    *(uptr*)(item+0x98)=(uptr)a7look_model_current_look_option19;
    model.menu_item_pair[0]=0x1532;
    model.menu_item_pair[1]=(uptr)item;
    model.menu_reverse_pair[0]=0x1532;
    const u32 *reverse=(const u32*)(base+0x3dd2960);
    for(u32 i=0;i<5424;i++)if(reverse[2*i]==0x7f8) {
        model.menu_reverse_pair[1]=reverse[2*i+1];
        break;
    }
    model.menu_alias_pair[0]=0x1532;model.menu_alias_pair[1]=0x1532;
#else
    const u32 *reverse=(const u32*)(base+0x3dd2960);u32 original_property=0;
    for(u32 i=0;i<5424;i++)if(reverse[2*i]==0x7f8){original_property=reverse[2*i+1];break;}
    for(u32 n=0;n<EXTRA_ITEMS;n++) {
        u8 *item=(u8*)model.menu_items+(19+n)*184;
        copy(item,(u8*)model.menu_items+12*184,184);
        *(u32*)(item+0)=0x1532+n;*(u32*)(item+4)=0x1532+n;
        *(u32*)(item+8)=0x0200ab32+n;
        *(u32*)(item+0x48)=0x02001ea4+3*n;
        *(u32*)(item+0x4c)=0x02001ea5+3*n;
        *(u32*)(item+0x60)=19+n;
        *(uptr*)(item+0x98)=(uptr)a7look_model_current_look_callback_at(n);
        model.menu_item_pair[2*n]=0x1532+n;model.menu_item_pair[2*n+1]=(uptr)item;
        model.menu_reverse_pair[2*n]=0x1532+n;model.menu_reverse_pair[2*n+1]=original_property;
        model.menu_alias_pair[2*n]=0x1532+n;model.menu_alias_pair[2*n+1]=0x1532+n;
    }
#endif
}

#if A7LOOK_NATIVE_ENUMS
/* The existing initializer owns its temporary maps. Borrow those descriptors
 * until its native constructor has deep-copied them, then release only the
 * new Current Look map constructed here. */
__attribute__((visibility("default")))
void a7look_model_register_enums(void *destination,
        const struct EnumRow *first,const struct EnumRow *last,u64 buckets) {
    uptr base=model.base;
    u32 count=(u32)(last-first);
    struct EnumRow *current=(void*)0;
    const struct EnumRow *original_base=(void*)0;
    copy(model.enum_rows,first,count*sizeof(struct EnumRow));
    for(u32 n=0;n<count;n++) {
        if(first[n].attribute==0x66b)current=&model.enum_rows[n];
        if(first[n].attribute==0x14f3)original_base=&first[n];
    }
    u32 pairs=0;
    for(struct EnumNode *node=current->values.first;node;node=node->next) {
        model.current_look_enums[pairs++]=(struct EnumPair){node->value,node->token};
    }
    /* Scalar tokens encode exactly (kind4, raw19..30). Their values are
     * independent of the property dictionary key. */
    static const u32 tokens[12]={
        0x3fb9,0x3fb8,0x3fb7,0x3fb6,0x3fb5,0x3fb4,
        0x3fb3,0x3fb2,0x3fb1,0x3fb0,0x3faf,0x3fae};
    for(u32 n=0;n<EXTRA_ITEMS;n++) {
        model.current_look_enums[pairs++]=(struct EnumPair){19+n,tokens[n]};
        struct EnumRow *added=&model.enum_rows[count+n];
        copy(added,original_base,sizeof(*added));
        added->attribute=attribute(n*FAMILIES);
    }
    ((void(*)(void*,const void*,u64,u64))(base+0x247ad24))(
        &current->values,model.current_look_enums,pairs,0);
    ((void(*)(void*,const void*,const void*,u64))(base+0x247ad5c))(
        destination,model.enum_rows,model.enum_rows+count+EXTRA_ITEMS,buckets);
    ((void(*)(void*))(base+0x247a650))(&current->values);
}
#endif

__attribute__((visibility("default"))) void *a7look_model_operations(void){return model.operations;}
__attribute__((visibility("default"))) u32 a7look_model_attribute(u32 family){return attribute(family);}
__attribute__((visibility("default"))) void *a7look_model_notices(void){return model.notices;}
__attribute__((visibility("default"))) void *a7look_model_flag_table(void){return model.flag_table;}
__attribute__((visibility("default"))) void *a7look_model_current_look_flags(void){return &model.current_look_flags;}
__attribute__((visibility("default"))) void *a7look_model_current_look_range(void){return model.current_look_range;}
__attribute__((visibility("default"))) void *a7look_model_current_look_callback(void){return (void*)a7look_model_current_look_option19;}
__attribute__((visibility("default"))) void *a7look_model_journal_formats(void){return model.journal_formats;}
__attribute__((visibility("default"))) void *a7look_model_journal_count(void){return &model.journal_count;}
__attribute__((visibility("default"))) u32 *a7look_model_values(u32 f){return &model.values[f];}
__attribute__((visibility("default"))) void *a7look_model_descriptors(u32 f){return model.descriptors[f];}
__attribute__((visibility("default"))) void *a7look_model_live_fields(void){return model.live;}
__attribute__((visibility("default"))) void *a7look_model_setting_fields(void){return model.setting;}
__attribute__((visibility("default"))) void *a7look_model_exclusion_storage(void){return model.exclusion_rows;}
__attribute__((visibility("default"))) void *a7look_model_range_fields(void){return model.range_fields;}
__attribute__((visibility("default"))) void *a7look_model_full_fields(void){return model.full_shadow;}
__attribute__((visibility("default"))) void *a7look_model_alternate_fields(void){return model.alternate_shadow;}
__attribute__((visibility("default"))) void a7look_model_clear_live_setting(void) {
    for(u32 f=0;f<FIELDS;f++)model.full_shadow[0][f]=0;
}
__attribute__((visibility("default"))) void *a7look_model_codec_fields(void){return model.codec_fields;}
__attribute__((visibility("default"))) void *a7look_model_temporary_setting(void){return model.temporary_setting;}
__attribute__((visibility("default"))) void *a7look_model_menu_items(void){return model.menu_items;}
__attribute__((visibility("default")))
void a7look_model_register_menu(void *catalog,u32 kind) {
    static const u32 constructors[4]={0x1c22738,0x1c23088,0x1c2414c,0x1c24340};
    const void *first;const void *last;
    if(kind==0){first=model.menu_item_pair;last=model.menu_item_pair+2*EXTRA_ITEMS;}
    else {
        const u32 *pair=kind==1?model.menu_reverse_pair:model.menu_alias_pair;
        first=pair;last=pair+2*EXTRA_ITEMS;
    }
    ((void(*)(void*,const void*,const void*))(model.base+constructors[kind]))(catalog,first,last);
}
__attribute__((visibility("default")))
void a7look_model_register_codec(void *catalog) {
    ((void(*)(void*,const void*,const void*))(model.base+0x301ed1c))(
        catalog,model.codec_fields,model.codec_fields+FIELDS);
}
static i32 full_setting_index(uptr snapshot) {
    if(snapshot==model.base+0x8894a78)return 0;
    if(snapshot==model.base+0x88bad88)return 1;
    return -1;
}
__attribute__((visibility("default")))
void a7look_model_capture_full_setting(uptr snapshot) {
    i32 index=full_setting_index(snapshot);
    if(index<0)return;
    for(u32 f=0;f<FIELDS;f++)
        model.full_shadow[index][f]=(FAMILY(f)==1 || FAMILY(f)==2)?model.values[f]:*(u32*)extra(f);
}
__attribute__((visibility("default")))
void a7look_model_capture_alternate_setting(void) {
    for(u32 f=0;f<FIELDS;f++)
        model.alternate_shadow[f]=(FAMILY(f)==1 || FAMILY(f)==2)?model.values[f]:*(u32*)extra(f);
}
__attribute__((visibility("default")))
u32 a7look_model_update_alternate_setting(const u8 *mask) {
    u32 changed=0;
    for(u32 f=0;f<FIELDS;f++)if(mask[attribute(f)]) {
        model.alternate_shadow[f]=*(u32*)(extra(f)+16);
        changed=1;
    }
    return changed;
}
__attribute__((visibility("default")))
u32 a7look_model_update_full_setting(const u8 *mask) {
    u32 changed=0;
    for(u32 f=0;f<FIELDS;f++)if(mask[attribute(f)]) {
        model.full_shadow[0][f]=*(u32*)(extra(f)+16);
        changed=1;
    }
    return changed;
}
__attribute__((visibility("default")))
void a7look_model_restore_full_setting(uptr snapshot,const u64 *context) {
    i32 index=full_setting_index(snapshot);
    if(index<0)return;
    /* Run the same native update/finalizer as the immediately preceding
     * original 18-record helpers, using the caller's existing context. */
    for(u32 f=0;f<FIELDS;f++) {
        struct NativeUpdate update={&model.values[f],extra(f),attribute(f),
            0,0,{0,0},context[1]};
        ((void(*)(void*,u32))(model.base+updates[FAMILY(f)]))(&update,model.full_shadow[index][f]);
        ((void(*)(void*))(model.base+finishes[FAMILY(f)]))(&update);
    }
}
__attribute__((visibility("default")))
struct ExclusionRange a7look_model_extend_exclusions(const struct ExclusionRow *first,
                                                   const struct ExclusionRow *last) {
    u32 count=(u32)(last-first),out=count;
    copy(model.exclusion_rows,first,count*sizeof(struct ExclusionRow));
    for(u32 family=0;family<FIELDS;family++) {
        if(FAMILY(family)==1 || FAMILY(family)==2)continue;
        u32 template_attribute=0x14f3+18*FAMILY(family);
        for(u32 n=0;n<count;n++)if(first[n].attribute==template_attribute) {
            copy(&model.exclusion_rows[out],&first[n],sizeof(struct ExclusionRow));
            model.exclusion_rows[out++].attribute=attribute(family);
            break;
        }
    }
    return (struct ExclusionRange){model.exclusion_rows,model.exclusion_rows+out};
}
__attribute__((visibility("default")))
void a7look_model_capture_scene(void *destination) {
    /* Caller retains the original scene-producer lock. Store values and
     * descriptor bytes together in that presenter's own snapshot tail. */
    u8 *out=destination;
    copy(out,model.values,sizeof(model.values));
    copy(out+SCENE_DESCRIPTOR_OFFSET,model.descriptors,sizeof(model.descriptors));
}
__attribute__((visibility("default"))) void a7look_model_load_saved(void) {
    for(u32 family=0;family<FIELDS;family++)set(family,&model.full_shadow[0][family]);
}
__attribute__((visibility("default"))) void a7look_model_load_setting(u32 setting) {
    for(u32 family=0;family<FIELDS;family++)set(family,&model.setting_shadow[setting][family]);
}
static i32 native_setting_index(uptr snapshot) {
    /* The same snapshot producer also serves temporary export buffers. Only
     * the thirteen actual mode records have a setting-shadow counterpart. */
    uptr delta=snapshot-(model.base+0x8839ae8);
    if(delta>=SETTING_COUNT*0x2074 || delta%0x2074)return -1;
    return (i32)(delta/0x2074);
}
static u32 *mode_codec_snapshot(uptr snapshot) {
    i32 index=native_setting_index(snapshot);
    if(index>=0)return model.setting_shadow[index];
    /* The original temporary-mode array ends exactly at88bacac, before
     * the deferred-ready byte and full deferred snapshot. */
    uptr delta=snapshot-(model.base+0x88a06c8);
    if(delta<SETTING_COUNT*0x2074 && delta%0x2074==0)
        return model.temporary_setting[delta/0x2074];
    return (u32*)0;
}
__attribute__((visibility("default")))
void a7look_model_copy_setting(uptr destination,uptr source) {
    u32 *to=mode_codec_snapshot(destination),*from=mode_codec_snapshot(source);
    if(to && from)copy(to,from,FIELDS*4);
}
__attribute__((visibility("default")))
void a7look_model_bind_codec(uptr snapshot,u32 operation,u32 *stack_fields) {
    u32 *values=stack_fields?stack_fields:mode_codec_snapshot(snapshot);
    for(u32 f=0;f<FIELDS;f++) {
        /* Original map lookup returns its48-byte native payload. Keep the
         * original key/count/width/type flags and serializer; only point
         * the added fields at this exact native snapshot's extra words. */
        u8 *field=((u8*(*)(void*,const u32*))(model.base+0x2f3b3f8))(
            (void*)(model.base+0x88d9260),&model.live[f].key);
        field[18]=values!=0;
        field[19]=operation==2;
        *(uptr*)(field+(operation==1?32:24))=values?(uptr)&values[f]:0;
        *(u64*)(field+40)=4;
    }
}
__attribute__((visibility("default")))
void a7look_model_capture_native_setting(uptr snapshot,u32 *stack_fields) {
    u32 *values=stack_fields?stack_fields:mode_codec_snapshot(snapshot);
    if(!values)return;
    for(u32 family=0;family<FIELDS;family++)
        values[family]=FAMILY(family)?model.values[family]:0;
}
__attribute__((visibility("default")))
u32 a7look_model_validate_setting(uptr snapshot,u32 mode,u8 *mask,u32 *stack_fields) {
    u32 *values=stack_fields?stack_fields:mode_codec_snapshot(snapshot);
    u32 valid=1;
    if(!values)return valid;
    for(u32 f=0;f<FIELDS;f++) {
        u32 key=attribute(f);
        /* Extend the original snapshot validator with exactly the same
         * native range check and invalid-field mask operation. */
        if(!((u32(*)(u32,u32,u32,u32))(model.base+0x28bbcc8))(
                key,values[f],mode,1)) {
            ((void(*)(u32,u8*))(model.base+0x2e1b068))(key,mask);
            valid=0;
        }
    }
    return valid;
}
static u32 validate_full_fields(const u32 *values,u8 *mask,u32 mode) {
    u32 valid=1;
    for(u32 f=0;f<FIELDS;f++) {
        u32 key=attribute(f);
        if(!((u32(*)(u32,u32,u32,u32))(model.base+0x28bbcc8))(
                key,values[f],mode,1)) {
            ((void(*)(u32,u8*))(model.base+0x2e1b068))(key,mask);
            valid=0;
        }
    }
    return valid;
}
__attribute__((visibility("default")))
u32 a7look_model_validate_current_full_setting(u8 *mask,u32 mode) {
    return validate_full_fields(model.full_shadow[0],mask,mode);
}
__attribute__((visibility("default")))
u32 a7look_model_validate_alternate_setting(u8 *mask,u32 mode) {
    return validate_full_fields(model.alternate_shadow,mask,mode);
}
__attribute__((visibility("default")))
u32 a7look_model_repair_setting(uptr snapshot,const u8 *mask,u32 *stack_fields) {
    u32 *values=stack_fields?stack_fields:mode_codec_snapshot(snapshot);
    u32 changed=0;
    if(!values)return changed;
    for(u32 f=0;f<FIELDS;f++)if(mask[attribute(f)]) {
        values[f]=*(u32*)(extra(f)+16);
        changed=1;
    }
    return changed;
}
__attribute__((visibility("default")))
void a7look_model_restore_native_setting(uptr snapshot) {
    u32 *values=mode_codec_snapshot(snapshot);
    if(values)for(u32 family=0;family<FIELDS;family++)set(family,&values[family]);
}
__attribute__((visibility("default"))) i32 a7look_model_index(u32 raw) {
#if A7LOOK_CUSTOM_SLOTS == 7
    if(raw==19)return ORIGINAL_ITEMS;
#else
    if(raw>=19 && raw<19+EXTRA_ITEMS)return raw-1;
#endif
    return ((i32(*)(u32))(model.base+0x2d508c0))(raw);
}
