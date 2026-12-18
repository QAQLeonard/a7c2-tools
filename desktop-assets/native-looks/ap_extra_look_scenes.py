"""Captured extra-look state in the existing native presenter object pool.

All nine A and six B snapshots retain their original presenter prefix and
member offsets. Each gets a captured record in its presenter's pool
tail. Converters read captured values and inhibition bytes, not live fields.
"""
from ap_extra_look_ui import labels
from ap_extra_look_layout import LookLayout

OWNERS=(
    dict(name='scr0132_0003',producer=0x1ed539c,data=0xeb0,prefix=0x13ea0,
         delete_entry=0x1c766f8,destructor=0x1c51000,sized_delete_site=0x1c76718,
         captures=(0x1ed5488,),snapshots=(0x3238,),converters=(0x1dc112c,),
         view=0xd0,outputs=(0x138,)),
    dict(name='scr0132_0001',producer=0x1f5ef2c,data=0x1038,prefix=0x4c748,
         delete_entry=0x1ca4ec4,destructor=0x1ca4e30,sized_delete_site=0x1ca4ee4,
         captures=(0x1f5f0ac,0x1f5f268,0x1f5f2a4,0x1f5f304),
         snapshots=(0x8f40,0xdc28,0xf238,0x10d50),
         converters=(0x1d2b9d0,0x1d2be70,0x1d2bf10,0x1d2c010),
         view=0x258,outputs=(0x1e8,0x438,0x488,0x508)),
    dict(name='scr0132_0002',producer=0x1ec8014,data=0xf80,prefix=0x3afb8,
         delete_entry=0x1c76724,destructor=0x1c5093c,sized_delete_site=0x1c76744,
         captures=(0x1ec80f8,0x1ec8308),snapshots=(0x5250,0xb760),
         converters=(0x1dbc508,0x1dbca88),view=0x1a0,outputs=(0x118,0x3d8)),
    dict(name='scr7051_001',producer=0x1edd01c,data=0xe50,prefix=0x16d90,
         delete_entry=0x1c6f444,destructor=0x1c5148c,sized_delete_site=0x1c6f464,
         captures=(0x1edd120,0x1edd078),snapshots=(0x29f8,0xf90),
         converters=(0x1dc3ac8,0x1dc3988),kinds=('A','B'),
         view=0x70,outputs=(0x148,0x68)),
    dict(name='scr7051_003',producer=0x1ef1df8,data=0xe50,prefix=0x16de0,
         delete_entry=0x1c6f418,destructor=0x1c52b34,sized_delete_site=0x1c6f438,
         captures=(0x1ef1efc,0x1ef1e54),snapshots=(0x29f8,0xf90),
         converters=(0x1dcbf4c,0x1dcbe0c),kinds=('A','B'),
         view=0x70,outputs=(0x148,0x68)),
    dict(name='scr7036_0029',producer=0x1ed9f98,data=0xe28,prefix=0x57b0,
         delete_entry=0x1c7471c,destructor=0x1c51124,sized_delete_site=0x1c7473c,
         captures=(0x1eda02c,),snapshots=(0x1248,),converters=(0x1dc28d0,),
         kinds=('B',),view=0x48,outputs=(0xd8,)),
    dict(name='scr7036_0030',producer=0x1edb63c,data=0xe70,prefix=0x5868,
         delete_entry=0x1c746f4,destructor=0x1c51368,sized_delete_site=0x1c74714,
         captures=(0x1edb76c,),snapshots=(0x1410,),converters=(0x1dc337c,),
         kinds=('B',),view=0x90,outputs=(0x218,)),
    dict(name='scr0135_0002',producer=0x1f5966c,data=0xe50,prefix=0xc2d0,
         delete_entry=0x1c74a40,destructor=0x1c49014,sized_delete_site=0x1c74a60,
         captures=(0x1f597d0,),snapshots=(0x22e0,),converters=(0x1d939e4,),
         kinds=('B',),view=0x70,outputs=(0x268,)),
    dict(name='scr0135_0104',producer=0x1f69c94,data=0xe18,prefix=0x59c8,
         delete_entry=0x1c749f0,destructor=0x1c531fc,sized_delete_site=0x1c74a10,
         captures=(0x1f69d28,),snapshots=(0x16f0,),converters=(0x1dce420,),
         kinds=('B',),view=0x38,outputs=(0xd8,)),
)


def scene_hooks(emit, ptr, symbols, slots=7):
    counts=LookLayout(slots)
    owners=[];instances=[]
    for definition in OWNERS:
        owner=dict(definition);owner['instances']=[]
        owner['new_size']=owner['prefix']+counts.snapshot_bytes*len(owner['captures'])
        # Native initializer 1e4b874 defines five fixed presenter pools;
        # the next global object begins at 7ca2190. The smallest interval
        # is 0x118000, including the final 7b8a190..7ca2190 interval.
        if owner['new_size']>0x118000:
            raise ValueError('Extended presenter exceeds its existing pool')
        for index,(capture_site,snapshot,converter_site,output) in enumerate(zip(
                owner['captures'],owner['snapshots'],owner['converters'],owner['outputs'])):
            record=owner['prefix']+counts.snapshot_bytes*index;delta=record-snapshot
            kind=owner.get('kinds',('A',)*len(owner['captures']))[index]
            original_capture=0x1e63254 if kind=='A'else 0x1e66344
            original_converter=0x23d4830 if kind=='A'else 0x23da3f0
            instance=dict(name=owner['name'],producer=owner['producer'],
                prefix=owner['prefix'],tail_bytes=counts.snapshot_bytes,snapshot=snapshot,
                snapshot_bytes=0x1328 if kind=='A'else 0x1010,kind=kind,
                record=record,capture_site=capture_site,original_capture=original_capture,
                converter_site=converter_site,converter=original_converter,output=output,
                call_start=converter_site-(24 if kind=='B'and owner['name'].startswith('scr7051')else 28),
                sized_delete_site=owner['sized_delete_site'])
            # The enclosing producer retains its original lock when the
            # nested snapshot producer returns. Each instance has its own
            # inline captured record, even within the same presenter.
            capture=emit([
                'stp x29,x30,[sp,#-0x30]!', 'mov x29,sp',
                'str x19,[sp,#16]', 'mov x19,x0',
                f'bl {original_capture}', 'str x0,[sp,#24]',
                f'mov x16,#{delta&65535}', f'movk x16,#{delta>>16},lsl #16',
                'add x0,x19,x16',f'bl {symbols["a7look_model_capture_scene"]}',
                'ldr x0,[sp,#24]', 'ldr x19,[sp,#16]',
                'ldp x29,x30,[sp],#0x30', 'ret'])
            # Preserve the caller's x27 and supply a real captured-record
            # pointer to the original converter; never bias array bases.
            converter=emit([
                'stp x29,x30,[sp,#-0x20]!', 'mov x29,sp',
                'str x27,[sp,#16]'if kind=='A'else'stp x27,x28,[sp,#16]',
                *([]if kind=='A'else['ldr w28,[x3,#0x20]']),
                f'mov x16,#{delta&65535}',
                f'movk x16,#{delta>>16},lsl #16',
                'add x27,x3,x16',f'bl {original_converter}',
                'ldr x27,[sp,#16]'if kind=='A'else'ldp x27,x28,[sp,#16]',
                'ldp x29,x30,[sp],#0x20','ret'])
            instance.update(capture=capture,converter_wrapper=converter)
            owner['instances'].append(instance);instances.append(instance)
        owners.append(owner)
    row=dict(instances[0]);row.update(owners=owners,instances=instances)
    reads = []
    # Native base/template selection reads the selected common base twice.
    # Native comparison then reads the eight selected scalar snapshot values.
    for site, family, result, original in [
        (0x23d488c, 0, 'w1', 'ldr w1,[x25,#0x30]'),
        (0x23d49e8, 0, 'w1', 'ldr w1,[x0,#0x30]'),
        (0x23d4a50, 3, 'w2', 'ldr w2,[x25,#0x368]'),
        (0x23d4a68, 4, 'w2', 'ldr w2,[x25,#0x560]'),
        (0x23d4a78, 5, 'w2', 'ldr w2,[x25,#0x758]'),
        (0x23d4a88, 6, 'w2', 'ldr w2,[x25,#0x950]'),
        (0x23d4a98, 7, 'w2', 'ldr w2,[x25,#0xb48]'),
        (0x23d4aa8, 8, 'w2', 'ldr w2,[x25,#0xd40]'),
        (0x23d4ab8, 9, 'w2', 'ldr w2,[x25,#0xf38]'),
        (0x23d4ac8, 10, 'w1', 'ldr w1,[x25,#0x1130]')]:
        selected=['cmp w16,#19', 'b.ne @old',f'ldr {result},[x27,#{family*4}]']
        if slots>7:
            selected=[*counts.normalize('w16',first=19),'mov x16,#44',
                      'madd x17,x17,x16,x27',f'ldr {result},[x17,#{family*4}]']
        wrapper = emit(lambda address: labels(address, [
            'stp x16,x17,[sp,#-0x20]!', 'mrs x16,nzcv',
            'str x16,[sp,#16]', 'ldr w16,[x26]',
            *selected, 'b @done',
            'old:', original, 'done:', 'ldr x16,[sp,#16]',
            'msr nzcv,x16', 'ldp x16,x17,[sp],#0x20',
            f'b {site+4}']))
        reads.append(dict(site=site, family=family, original=original,
                          wrapper=wrapper))
    # Preserve the original 10..15 predicate, admitting only the extra raw19
    # on the same custom-base/template path. Long conditional B is avoided.
    custom_select=['cmp w20,#19', 'b.ne @old']
    primary_select=['cmp w0,#9', 'b.ne @old']
    if slots>7:
        custom_select=['stp x16,x17,[sp,#-0x10]!',
            'sub w16,w20,#19',f'cmp w16,#{counts.extras-1}',
            'ldp x16,x17,[sp],#0x10','b.hi @old']
        primary_select=['stp x16,x17,[sp,#-0x10]!',
            'sub w16,w0,#9',f'cmp w16,#{counts.extras-1}',
            'ldp x16,x17,[sp],#0x10','b.hi @old']
    custom = emit(lambda address: labels(address, [
        *custom_select, 'mov w1,#0',
        'old:', 'cmp w1,#5', 'b 0x23d49e0']))
    primary = emit(lambda address: labels(address, [
        *primary_select, 'b 0x23d49c8',
        'old:', 'cmp w0,#5', 'b 0x23d48c4']))
    row.update(reads=reads, custom_site=0x23d49dc, custom=custom,
               primary_site=0x23d48c0, primary=primary)
    row['B_reads']=b_selected_read_hooks(emit,slots)
    return row


def b_selected_read_hooks(emit,slots=7):
    """Selected parameter and inhibition bytes in native converter23da3f0."""
    rows=[];counts=LookLayout(slots)
    for site,family,result,original,flag in [
        (0x23da454,3,'w0','ldr w0,[x21,#0x50]',False),
        (0x23da45c,3,'w0','ldrb w0,[x20,#0xac]',True),
        (0x23da46c,4,'w0','ldr w0,[x21,#0x248]',False),
        (0x23da474,4,'w0','ldrb w0,[x20,#0x2a4]',True),
        (0x23da484,5,'w0','ldr w0,[x21,#0x440]',False),
        (0x23da48c,5,'w0','ldrb w0,[x20,#0x49c]',True),
        (0x23da49c,6,'w0','ldr w0,[x21,#0x638]',False),
        (0x23da4a4,6,'w0','ldrb w0,[x20,#0x694]',True),
        (0x23da4b4,7,'w0','ldr w0,[x21,#0x830]',False),
        (0x23da4bc,7,'w0','ldrb w0,[x20,#0x88c]',True),
        (0x23da4cc,8,'w0','ldr w0,[x21,#0xa28]',False),
        (0x23da4d4,8,'w0','ldrb w0,[x20,#0xa84]',True),
        (0x23da4e4,10,'w0','ldr w0,[x21,#0xe18]',False),
        (0x23da508,10,'w0','ldrb w0,[x22,#0xe74]',True),
        (0x23da540,9,'w1','ldr w1,[x21,#0xc20]',False),
        (0x23da548,9,'w1','ldrb w1,[x20,#0xc7c]',True),
        (0x23da558,10,'w0','ldrb w0,[x20,#0xe74]',True)]:
        offset=counts.descriptor_offset+40*family+20 if flag else family*4
        load='ldrb'if flag else'ldr'
        selected=['cmp w28,#19','b.ne @old',f'{load} {result},[x27,#{offset}]']
        if slots>7:
            selected=[*counts.normalize('w28',first=19),f'mov x16,#{440 if flag else 44}',
                'madd x17,x17,x16,x27',f'{load} {result},[x17,#{offset}]']
        wrapper=emit(lambda address:labels(address,[
            'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
            *selected,
            'b @done','old:',original,'done:','ldr x16,[sp,#16]',
            'msr nzcv,x16','ldp x16,x17,[sp],#0x20',f'b {site+4}']))
        rows.append(dict(site=site,family=family,flag=flag,original=original,wrapper=wrapper))
    return rows
