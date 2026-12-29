"""The native remote_presenter refresh and its captured look consumers."""
from ap_extra_look_ui import labels
from ap_extra_look_layout import LookLayout

PREFIX=0x96af8
SNAPSHOT=0x891c8
TAIL=512


def remote_hooks(emit,ptr,layout,slots=7):
    counts=LookLayout(slots);tail=counts.snapshot_bytes
    copies=[];reads=[]
    families=(10,3,6,9,4,0,7,5,8)
    starts=((0x23f725c,False),(0x23fd364,True))
    for first,descriptor in starts:
        for n,family in enumerate(families):
            site=first+n*28+20
            # Match the A/B scene snapshot during a preview. Numeric values
            # are the first word of each live descriptor, but the presenter
            # still packs them as four-byte scalars. Keep the base committed.
            from_descriptor=descriptor or family>=3
            source=layout['descriptors'if from_descriptor else'values'][family]
            source_stride=440 if from_descriptor else 44
            stride=440 if descriptor else 44
            destination=PREFIX+(counts.descriptor_offset+40*family if descriptor else family*4)
            body=[f'add x16,x19,#{destination>>12},lsl #12',
                  f'add x16,x16,#{destination&4095}',*ptr('x17',source)]
            if descriptor:
                for off in range(0,40,8):body += [f'ldr x15,[x17,#{off}]',f'str x15,[x16,#{off}]']
            else:body += ['ldr w15,[x17]','str w15,[x16]']
            if slots==7:
                wrapper=emit(['stp x15,x16,[sp,#-0x20]!','stp x17,x30,[sp,#16]',
                    *ptr('x16',0x165d3e0),'blr x16',*body,'ldp x17,x30,[sp,#16]',
                    'ldp x15,x16,[sp],#0x20','ret'])
            else:
                wrapper=emit(lambda address:labels(address,[
                    'stp x14,x15,[sp,#-0x40]!','stp x16,x17,[sp,#16]',
                    'str x30,[sp,#32]',*ptr('x16',0x165d3e0),'blr x16',
                    'mrs x14,nzcv','str x14,[sp,#40]',
                    f'add x16,x19,#{destination>>12},lsl #12',
                    f'add x16,x16,#{destination&4095}',*ptr('x17',source),
                    f'mov w14,#{counts.extras}','copy:',
                    *([item for off in range(0,40,8)for item in
                        (f'ldr x15,[x17,#{off}]',f'str x15,[x16,#{off}]')]
                      if descriptor else ['ldr w15,[x17]','str w15,[x16]']),
                    f'add x16,x16,#{stride}',f'add x17,x17,#{source_stride}',
                    'subs w14,w14,#1','b.ne @copy',
                    'ldr x14,[sp,#40]','msr nzcv,x14','ldr x30,[sp,#32]',
                    'ldp x16,x17,[sp,#16]','ldp x14,x15,[sp],#0x40','ret']))
            copies.append(dict(site=site,original='bl 0x165d3e0',wrapper=wrapper,
                               family=family,descriptor=descriptor,source=source,
                               destination=destination,bytes=40 if descriptor else 4,
                               extras=counts.extras,stride=stride,source_stride=source_stride))

    # The original native range check observes eighteen original attributes.
    # Include the corresponding extra field in that same changed-bit query.
    notify=[]
    for f in range(11):
        notify += [f'mov w16,#{0x14e9+18*f}','cmp w20,w16',f'b.ne @next{f}']
        for extra in range(counts.extras):
            notify += [f'mov w0,#{layout["attributes"][extra*11+f]}','bl 0x24cb008']
            if extra<counts.extras-1:notify += ['cbnz w0,@done']
        notify += ['b @done',f'next{f}:']
    notify+=['mov w0,#0']
    notification=emit(lambda address:labels(address,[
        'cbnz w0,@done','cmp x21,#18','b.ne @done',*notify,
        'done:','ldp x19,x20,[sp,#0x10]','b 0x23e9520']))

    # Initialize only the owned tail; preserve the original vtable store.
    initialize_body=[*[f'stp xzr,xzr,[x16,#{off}]'for off in range(0,tail,16)]]
    if slots>7:
        initialize_body=['mrs x17,nzcv','str x17,[sp,#16]',
            f'mov x17,#{tail//16}','clear:','stp xzr,xzr,[x16],#16',
            'subs x17,x17,#1','b.ne @clear','ldr x17,[sp,#16]','msr nzcv,x17']
    frame=0x10 if slots==7 else 0x20
    initialize=emit(lambda address:labels(address,[
        f'stp x16,x17,[sp,#-{frame}]!',f'add x16,x19,#{PREFIX>>12},lsl #12',
        f'add x16,x16,#{PREFIX&4095}',
        *initialize_body,
        f'ldp x16,x17,[sp],#{frame}','str x0,[x21],#8','b 0x23ea4b0']))
    windows=[dict(site=0x1e4b784,original='mov x0,#0x6af8',replacement=f'mov x0,#{(PREFIX+tail)&65535}'),
             dict(site=0x24198c0,original='mov x1,#0x6af8',replacement=f'mov x1,#{(PREFIX+tail)&65535}'),
             dict(site=0x23ea4ac,original='str x0,[x21],#8',replacement=f'b {initialize}'),
             dict(site=0x23e951c,original='ldp x19,x20,[sp,#0x10]',replacement=f'b {notification}')]

    def read(site,original,index,destination,kind,family,indirect):
        delta=PREFIX-SNAPSHOT+(counts.descriptor_offset+40*family if kind=='descriptor'else family*4)
        selected=[f'ldr x17,[{indirect}]',f'add x17,x17,#{delta>>12},lsl #12']
        if kind=='descriptor':selected += [f'add {destination},x17,#{delta&4095}']
        else:selected += [f'ldr {destination},[x17,#{delta&4095}]']
        if slots==7:
            wrapper=emit(lambda address:labels(address,[
                'stp x16,x17,[sp,#-0x10]!','mrs x16,nzcv',
                f'cmp {index},#18','b.ne @old',*selected,'b @done',
                'old:',original,'done:','msr nzcv,x16',
                'ldp x16,x17,[sp],#0x10',f'b {site+4}']))
        else:
            selected=[f'mov x16,#{440 if kind=="descriptor"else 44}',
                'mul x17,x17,x16',f'ldr x16,[{indirect}]','add x17,x16,x17',
                f'add x17,x17,#{delta>>12},lsl #12']
            selected += ([f'add {destination},x17,#{delta&4095}']if kind=='descriptor'
                else [f'ldr {destination},[x17,#{delta&4095}]'])
            wrapper=emit(lambda address:labels(address,[
                'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
                *counts.normalize(index),*selected,'b @done','old:',original,
                'done:','ldr x16,[sp,#16]','msr nzcv,x16',
                'ldp x16,x17,[sp],#0x20',f'b {site+4}']))
        reads.append(dict(site=site,original=original,wrapper=wrapper,index=index,
                          destination=destination,kind=kind,family=family,indirect=indirect,
                          snapshot_delta=delta))

    for family,descriptor,value in [(3,0x240e554,0x240e568),(6,0x240e62c,0x240e640),
            (9,0x240e704,0x240e718),(4,0x240e7d8,0x240e7ec),
            (7,0x240e8b0,0x240e8c4),(5,0x240e984,0x240e998),
            (8,0x240ea58,0x240ea6c),(10,0x240eb2c,0x240eb40)]:
        read(descriptor,'madd x2,x0,x3,x2','x0','x2','descriptor',family,'x19')
        read(value,'ldr w0,[x1,x0,lsl #2]','x0','w0','value',family,'x19')
    read(0x240f004,'ldr w1,[x1,x19,lsl #2]','x19','w1','value',0,'x25')
    for site,dest,mult in [(0x240ec3c,'x0','x0')]+[
            (at,'x2','x2')for at in range(0x240ec60,0x240ee59,0x38)]+[(0x240ee90,'x1','x2')]:
        read(site,f'madd {dest},x19,{mult},x1','x19',dest,'descriptor',0,'x25')
    return dict(prefix_bytes=PREFIX,tail_bytes=tail,new_size=PREFIX+tail,
                snapshot_offset=SNAPSHOT,copies=copies,reads=reads,windows=windows,
                notification_site=0x23e951c,notification_wrapper=notification,
                constructor_site=0x23ea4ac,initialize=initialize,
                original_refresh=0x23ec8ec,native_changed_bit_getter=0x24cb008,
                copy_under_original_lock=True)
