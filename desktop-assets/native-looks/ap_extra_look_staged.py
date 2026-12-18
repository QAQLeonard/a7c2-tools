"""Exact selected-descriptor reads and native template-reset record routing."""
from ap_extra_look_ui import labels

STAGED_READS=(
    (0x310f67c,0,'x1',18,'madd x0,x1,x2,x0'),
    (0x310f690,3,'x1',18,'madd x0,x1,x20,x0'),
    (0x310f6a4,4,'x1',18,'madd x0,x1,x20,x0'),
    (0x310f6b8,5,'x1',18,'madd x0,x1,x20,x0'),
    (0x310f6cc,6,'x1',18,'madd x0,x1,x20,x0'),
    (0x310f6e0,7,'x1',18,'madd x0,x1,x20,x0'),
    (0x310f6f4,8,'x1',18,'madd x0,x1,x20,x0'),
    (0x310f708,9,'x1',18,'madd x0,x1,x20,x0'),
    (0x310f71c,10,'x1',18,'madd x0,x1,x20,x0'),
    (0x32112dc,0,'x22',18,'madd x0,x22,x1,x0'),
    (0x32112f4,3,'x22',432,'add x0,x0,x22'),
    (0x3211304,4,'x22',432,'add x0,x0,x22'),
    (0x3211314,5,'x22',432,'add x0,x0,x22'),
    (0x3211324,6,'x22',432,'add x0,x0,x22'),
    (0x3211334,7,'x22',432,'add x0,x0,x22'),
    (0x3211344,8,'x22',432,'add x0,x0,x22'),
    (0x3211354,9,'x22',432,'add x0,x0,x22'),
    (0x3211364,10,'x22',432,'add x0,x0,x22'),
)
RESET_RECORDS=(
    (3,0x261621c,0x2616278,0x2614e00),
    (4,0x26162b8,0x261630c,0x2615060),
    (5,0x261634c,0x26163a0,0x26152c0),
    (6,0x26163e0,0x2616434,0x2615520),
    (7,0x2616474,0x26164c8,0x2615780),
    (8,0x2616508,0x261655c,0x26159e0),
    (9,0x261659c,0x26165f8,0x2615c40),
    (10,0x2616630,0x2616684,0x2615ea0),
)


def staged_read_hooks(emit,ptr,layout,slots=7):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    rows=[]
    for site,family,index,new_index,original in STAGED_READS:
        if slots!=7:
            wrapper=emit(lambda address:labels(address,[
                'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
                *config.normalize(index,scale=24 if new_index==432 else 1),
                *config.live_read(ptr,layout['descriptors'][family],'x0',descriptor=True),
                'b @done','old:',original,'done:','ldr x16,[sp,#16]','msr nzcv,x16',
                'ldp x16,x17,[sp],#0x20',f'b {site+4}']))
            rows.append(dict(site=site,family=family,index=index,new_index=new_index,original=original,
                wrapper=wrapper,descriptors=layout['descriptors'][family::11]))
            continue
        wrapper=emit(lambda address:labels(address,[
            'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
            f'cmp {index},#{new_index}','b.ne @old',
            *ptr('x0',layout['descriptors'][family]),'b @done',
            'old:',original,'done:','ldr x16,[sp,#16]','msr nzcv,x16',
            'ldp x16,x17,[sp],#0x20',f'b {site+4}']))
        rows.append(dict(site=site,family=family,index=index,new_index=new_index,
            original=original,wrapper=wrapper,descriptor=layout['descriptors'][family]))
    return rows


def reset_record_hooks(emit,ptr,layout,slots=7):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    rows=[]
    for family,prepare_site,finish_site,finish in RESET_RECORDS:
        getter=0x287ee24+family*0x28
        if slots!=7:
            prepare=emit(lambda address:labels(address,[
                'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
                *config.normalize('x22','done',scale=24),
                'mov x16,#11','mul x17,x17,x16',f'add x17,x17,#{family}','str x17,[sp,#24]',
                *ptr('x16',layout['values'][0]),'add x16,x16,x17,lsl #2','str x16,[x29,#0x90]',
                'mov x16,#40','mul x17,x17,x16',*ptr('x16',layout['descriptors'][0]),
                'add x17,x17,x16','str x17,[x29,#0x98]',
                'ldr w17,[sp,#24]','mov w16,#0x379d','cmp w17,#0','cinc w16,w16,ne',
                'add w16,w16,w17','str w16,[x29,#0xa0]','done:',
                'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',f'b {getter}']))
            finalize=emit(lambda address:labels(address,[
                'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
                *config.normalize('x22','done',scale=24),
                'ldr x16,[x0]','ldr w16,[x16]','ldr x17,[x0,#8]','str w16,[x17,#16]',
                'done:','ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',f'b {finish}']))
            rows.append(dict(family=family,prepare_site=prepare_site,prepare=prepare,getter=getter,
                finish_site=finish_site,finalize=finalize,finish=finish,
                attributes=layout['attributes'][family::11],original_template_source=True,
                original_context_lock_journal_stores_notices=True))
            continue
        prepare=emit(lambda address:labels(address,[
            'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
            'cmp x22,#432','b.ne @done',
            *ptr('x16',layout['values'][family]),
            *ptr('x17',layout['descriptors'][family]),
            'stp x16,x17,[x29,#0x90]',f'mov w16,#{layout["attributes"][family]}',
            'str w16,[x29,#0xa0]','done:',
            'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',
            f'b {getter}']))
        finalize=emit(lambda address:labels(address,[
            'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
            'cmp x22,#432','b.ne @done',
            'ldr x16,[x0]','ldr w16,[x16]','ldr x17,[x0,#8]',
            'str w16,[x17,#16]','done:',
            'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',
            f'b {finish}']))
        rows.append(dict(family=family,prepare_site=prepare_site,prepare=prepare,
            getter=getter,finish_site=finish_site,finalize=finalize,finish=finish,
            attribute=layout['attributes'][family],original_template_source=True,
            original_context_lock_journal_stores_notices=True))
    return rows


def reset_custom_hooks(emit,slots=7):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    rows=[]
    for site,target in [(0x261683c,0x261686c),(0x2616a2c,0x2616a58)]:
        if slots!=7:
            wrapper=emit(lambda address:labels(address,[
                'stp x16,x17,[sp,#-0x10]!',*config.normalize('w0',first=19),
                'cmp w0,w0','ldp x16,x17,[sp],#0x10',f'b {target}',
                'old:','ldp x16,x17,[sp],#0x10','cmp w0,#15',f'b {site+4}']))
            rows.append(dict(site=site,wrapper=wrapper,custom_target=target,
                original='cmp w0,#15',existing6_rules_unchanged=True))
            continue
        wrapper=emit(lambda address:['cmp w0,#19',f'b.ne {address+12}',
                      f'b {target}','cmp w0,#15',f'b {site+4}'])
        rows.append(dict(site=site,wrapper=wrapper,custom_target=target,
                         original='cmp w0,#15',existing6_rules_unchanged=True))
    return rows
