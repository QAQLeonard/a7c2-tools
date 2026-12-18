"""Route audited current-look editors to the seventh field record.

The existing editor still owns its lock, context, journal, stores and notices.
Only its new-index pointer/attribute preparation differs; old indexes tail-call
the original getter and continue through their original instructions.
"""

CURRENT_EDITORS=(
    (0,0x2614bcc,0x2614ca4,0x2614d04),
    (3,0x2614e34,0x2614f0c,0x2614f58),
    (4,0x2615094,0x261516c,0x26151b8),
    (5,0x26152f4,0x26153cc,0x2615418),
    (6,0x2615554,0x261562c,0x2615678),
    (7,0x26157b4,0x261588c,0x26158d8),
    (8,0x2615a14,0x2615aec,0x2615b38),
    (9,0x2615c74,0x2615d4c,0x2615d98),
    (10,0x2615ed4,0x2615fac,0x2615ff8),
)


def current_editor_hooks(emit,ptr,layout,slots=7):
    from ap_extra_look_layout import LookLayout
    from ap_extra_look_ui import labels
    config=LookLayout(slots)
    rows=[]
    for family,function,site,resume in CURRENT_EDITORS:
        getter=0x287ee10+family*0x28
        value=layout['values'][family];desc=layout['descriptors'][family]
        attribute=layout['attributes'][family]
        if slots!=7:
            prefix=[*config.normalize('w19'),
                'mov w16,#11','mul w17,w17,w16',f'add w17,w17,#{family}',
                'str w17,[sp,#24]',*ptr('x20',layout['values'][0]),
                'add x20,x20,w17,uxtw #2',*ptr('x16',layout['descriptors'][0])]
            assigned=['ldr w17,[sp,#24]','mov w16,#0x379d','cmp w17,#0','cinc w16,w16,ne']
            if family==0:
                prepare=[*prefix,'mov x25,#40','madd x17,x17,x25,x16',
                    'ldr x25,[x17,#8]','str wzr,[x17,#16]','mov w22,#0',
                    *assigned,'add w19,w16,w17',
                    'mov x2,x25','cmp x2,#0','csel x2,x20,x2,eq',
                    'mov x0,x21','mov w1,w19','add x3,x29,#0x5c','str w22,[x3]','mov x4,#4']
            else:
                prepare=[*prefix,'mov x19,#40','madd x19,x17,x19,x16',
                    'mov x2,x20','add x3,x29,#0x5c','str w22,[x29,#0x5c]',
                    'stp x2,x19,[x29,#0x70]',*assigned,'add w1,w16,w17',
                    'str w1,[x29,#0x80]','str x21,[x29,#0x88]',
                    'strb wzr,[x29,#0x84]','strb wzr,[x29,#0x85]',
                    'ldr x0,[x19,#8]','str w22,[x19,#16]','mov x4,#24']
            wrapper=emit(lambda address:labels(address,[
                'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
                *prepare,'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',f'b {resume}',
                'old:','ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',f'b {getter}']))
            rows.append(dict(family=family,function=function,site=site,resume=resume,getter=getter,
                wrapper=wrapper,attributes=layout['attributes'][family::11],new_context_or_lock=False,
                original_store_and_notify=True))
            continue
        if family==0:
            prepare=[*ptr('x20',value),*ptr('x17',desc),
                'ldr x25,[x17,#8]','str wzr,[x17,#16]',
                'mov w22,#0',f'mov w19,#{attribute}',
                'mov x2,x25','cmp x2,#0','csel x2,x20,x2,eq',
                'mov x0,x21','mov w1,w19','add x3,x29,#0x5c',
                'str w22,[x3]','mov x4,#4']
        else:
            prepare=[*ptr('x20',value),*ptr('x19',desc),
                'mov x2,x20','add x3,x29,#0x5c','str w22,[x29,#0x5c]',
                'stp x2,x19,[x29,#0x70]',f'mov w1,#{attribute}',
                'str w1,[x29,#0x80]','str x21,[x29,#0x88]',
                'strb wzr,[x29,#0x84]','strb wzr,[x29,#0x85]',
                'ldr x0,[x19,#8]','str w22,[x19,#16]','mov x4,#24']
        wrapper=emit(lambda address:[
            'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
            'cmp w19,#18',f'b.eq {address+9*4}',
            'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',
            f'b {getter}',*prepare,
            'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',
            f'b {resume}'])
        rows.append(dict(family=family,function=function,site=site,resume=resume,
            getter=getter,wrapper=wrapper,attribute=attribute,value=value,descriptor=desc,
            new_context_or_lock=False,original_store_and_notify=True))
    return rows
