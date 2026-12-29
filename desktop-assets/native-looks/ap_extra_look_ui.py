"""Audited descriptor selection in native edit callbacks and availability UI."""

OLD_DESCRIPTORS=(0x7eace98,0x7ead090,0x7ead288,0x7ead480,
                 0x7ead678,0x7ead870,0x7eada68,0x7eadc60)


def labels(address,lines):
    """Resolve local labels into exact A64 instruction addresses."""
    symbols={};pc=address
    for line in lines:
        if line.endswith(':'):symbols[line[:-1]]=pc
        else:pc+=4
    return [line.split('@')[0]+str(symbols[line.split('@')[1]])
            if '@'in line else line for line in lines if not line.endswith(':')]


def ui_descriptor_hooks(emit,ptr,layout,slots=7):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    rows=[]
    for n in range(8):
        family=n+3;site=0x1b112b8+0xc8*n;getter=0x287ee24+0x28*family
        original=[f'bl {getter}','mov x1,#24','madd x21,x21,x1,x0']
        wrapper=emit(lambda address:labels(address,[
            'stp x16,x30,[sp,#-0x20]!','str x17,[sp,#16]',f'bl {getter}',
            'mov x1,#24','mrs x16,nzcv','str x16,[sp,#24]',
            f'cmp x21,#{config.models}','b.hs @inactive',
            *config.normalize('x21'),
            *config.live_read(ptr,layout['descriptors'][family],'x21',descriptor=True),
            'b @done','inactive:',*ptr('x21',layout['unavailable_descriptor']),
            'b @done','old:','madd x21,x21,x1,x0','done:',
            'ldr x16,[sp,#24]','msr nzcv,x16','ldr x17,[sp,#16]','ldp x16,x30,[sp],#0x20','ret']))
        row=dict(site=site,wrapper=wrapper,family=family,original=original,
                 callback=0x1b1124c+0xc8*n,descriptors=layout['descriptors'][family::11])
        if slots==7:row['descriptor']=layout['descriptors'][family]
        rows.append(row)

    def availability(address):
        # This instruction is shared. Restrict the disabled fallback to the
        # eight audited look arrays. Unrelated arrays keep native indexing.
        lines=['stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
               f'cmp x20,#{config.original_models}','b.lo @old',
               f'sub x17,x20,#{config.original_models}']
        for n,old in enumerate(OLD_DESCRIPTORS):
            lines += [*ptr('x16',old),'cmp x0,x16',f'b.ne @next{n}',
                      f'cmp x17,#{config.extras}','b.hs @inactive',
                      *config.live_read(ptr,layout['descriptors'][n+3],'x0',descriptor=True),
                      'b @done',f'next{n}:']
        lines += ['old:','madd x0,x20,x1,x0','b @done',
                  'inactive:',*ptr('x0',layout['unavailable_descriptor']),'done:',
                  'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',
                  'b 0x21ae03c']
        return labels(address,lines)
    shared=emit(availability)
    rows.append(dict(site=0x21ae038,wrapper=shared,original=['madd x0,x20,x1,x0'],
        shared_availability=True,families=list(range(3,11))))
    return rows
