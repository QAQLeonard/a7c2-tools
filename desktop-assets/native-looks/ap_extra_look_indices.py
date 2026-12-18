"""Exact scalar indexed reads for the seventh AP model entry.

Original eighteen-entry arrays/getters stay native. These adapters replace only
the audited getter/load pairs; snapshot copies and editors are separate paths.
"""

VALUE_PAIRS=(
    (0x1880470,0,'w0','w19','sxtw'),
    (0x18804d4,0,'w0','w19','sxtw'),
    (0x1b605d4,0,'w20','w23','sxtw'),
    (0x21aff14,0,'w22','w25','sxtw'),
    (0x21b0464,0,'w24','x26','lsl'),
    (0x2616a58,0,'w0','w21','sxtw'),
    (0x2dfdc08,3,'w0','x19','lsl'),
    (0x2dfdc14,4,'w0','x19','lsl'),
    (0x2dfdc20,5,'w0','x19','lsl'),
    (0x2dfdc2c,6,'w0','x19','lsl'),
    (0x2dfdc38,7,'w0','x19','lsl'),
    (0x2dfdc44,8,'w0','x19','lsl'),
    (0x2dfdc50,9,'w0','x19','lsl'),
    (0x2dfdc5c,10,'w0','x19','lsl'),
    (0x2e0dfac,1,'w0','w20','sxtw'),
    (0x2e0dfd0,2,'w0','w20','sxtw'),
    (0x2e13c98,1,'w1','w21','sxtw'),
    (0x2e13cbc,2,'w1','w21','sxtw'),
    (0x2e365d0,1,'w1','w20','sxtw'),
    (0x2e365f8,2,'w1','w20','sxtw'),
    (0x2e3cf78,1,'w0','w19','sxtw'),
    (0x2e3cfa0,2,'w0','w19','sxtw'),
    (0x310f7b0,0,'w0','x20','lsl'),
    (0x310f7bc,3,'w0','x20','lsl'),
    (0x310f7c8,4,'w0','x20','lsl'),
    (0x310f7d4,5,'w0','x20','lsl'),
    (0x310f7e0,6,'w0','x20','lsl'),
    (0x310f7ec,7,'w0','x20','lsl'),
    (0x310f7f8,8,'w0','x20','lsl'),
    (0x310f804,9,'w0','x20','lsl'),
    (0x310f810,10,'w0','x20','lsl'),
    (0x311b5ec,0,'w0','x19','lsl'),
    (0x3211438,0,'w0','x22','lsl'),
    (0x3211444,3,'w0','x22','lsl'),
    (0x3211450,4,'w0','x22','lsl'),
    (0x321145c,5,'w0','x22','lsl'),
    (0x3211468,6,'w0','x22','lsl'),
    (0x3211474,7,'w0','x22','lsl'),
    (0x3211480,8,'w0','x22','lsl'),
    (0x321148c,9,'w0','x22','lsl'),
    (0x3211498,10,'w0','x22','lsl'),
)

# These UI helpers call a native alias getter rather than the SDK getter.
# Keep that call: in addition to X0, it returns the property group key in X1.
ALIAS_VALUE_PAIRS=tuple(
    (0x21ae49c+n*0x2c0+delta,3+n,destination,'x20','lsl',0x21ad8cc+n*0x18)
    for n in range(8)
    for delta,destination in [(0,'w21'),(0x20,'w20'),(0x6c,'w21'),(0x8c,'w20')]
)


def indexed_value_hooks(emit,ptr,values,slots=7):
    from ap_extra_look_layout import LookLayout
    from ap_extra_look_ui import labels
    config=LookLayout(slots)
    rows=[]
    pairs=tuple((*row,0x287ee10+row[1]*0x28) for row in VALUE_PAIRS)+ALIAS_VALUE_PAIRS
    for site,family,destination,index,extension,getter in pairs:
        original_load=f'ldr {destination},[x0,{index},{extension} #2]'
        # Scratch registers and flags are explicitly retained. The original
        # getter still runs, preserving its X0/X1 result for non-X0 loads.
        if destination in ['w16','w17'] or index in ['w16','w17','x16','x17']:
            raise ValueError('Audited indexed-load scratch assignment changed')
        value=values[family]
        if slots==7:
            wrapper=emit(lambda address:[
                'stp x16,x30,[sp,#-0x20]!','str x17,[sp,#16]',f'bl {getter}',
                'mrs x16,nzcv',f'cmp {index},#18',f'b.ne {address+9*4}',
                *ptr('x17',value)[:1],
                f'ldr {destination},[x17,#{value&4095}]',f'b {address+10*4}',
                original_load,'msr nzcv,x16','ldr x17,[sp,#16]',
                'ldp x16,x30,[sp],#0x20','ret'])
        else:
            wrapper=emit(lambda address:labels(address,[
                'stp x16,x30,[sp,#-0x20]!','str x17,[sp,#16]',f'bl {getter}',
                'mrs x16,nzcv','str x16,[sp,#24]',*config.normalize(index),
                *config.live_read(ptr,value,destination),'b @done',
                'old:',original_load,'done:','ldr x16,[sp,#24]','msr nzcv,x16',
                'ldr x17,[sp,#16]','ldp x16,x30,[sp],#0x20','ret']))
        rows.append(dict(site=site,family=family,destination=destination,index=index,
                         extension=extension,getter=getter,value=value,wrapper=wrapper,
                         original_load=original_load))
    return rows


def captured_base_hook(emit,slots=7):
    """The capture at 30D90B4 selects its ST baseline from its own snapshot."""
    from ap_extra_look_ui import labels
    site=0x30d90c4
    original='ldrsw x0,[x0,#0x574]'
    if slots!=7:
        from ap_extra_look_layout import LookLayout
        config=LookLayout(slots)
        wrapper=emit(lambda address:labels(address,[
            'stp x16,x17,[sp,#-0x10]!','mrs x16,nzcv',
            'ldr x17,[x29,#0x78]','sub x17,x0,x17','sub x17,x17,#72',
            f'cmp x17,#{(config.extras-1)*4}','b.hi @old','tst x17,#3','b.ne @old',
            'mov x0,#0','b @done','old:',original,'done:',
            'msr nzcv,x16','ldp x16,x17,[sp],#0x10',f'b {site+4}']))
        return dict(site=site,original=original,wrapper=wrapper,new_model_indices=list(range(18,config.models)))
    wrapper=emit(lambda address:labels(address,[
        'stp x16,x17,[sp,#-0x10]!','mrs x16,nzcv',
        # X0 was formed from the snapshot pointer at [X29+78] and the
        # decoded index. X1 has already been reused for another argument.
        'ldr x17,[x29,#0x78]','sub x17,x0,x17','cmp x17,#72','b.ne @old',
        'mov x0,#0','b @done','old:',original,'done:',
        'msr nzcv,x16','ldp x16,x17,[sp],#0x10',f'b {site+4}']))
    return dict(site=site,original=original,wrapper=wrapper,new_model_index=18)
