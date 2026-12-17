"""Link the appended custom-look model into an existing 4.11 AP component.

This creates an offline AP image. It preserves the pre-capture DT_INIT path and
existing LOAD extents, declares separate new RX/RW ranges, and adds native
fields through registry constructors. Original array addresses stay unchanged.
Mode snapshot/write/primary recall hooks retain the original native path.
The matching CP consumers are composed by the product firmware entry.
"""
from pathlib import Path
from io import BytesIO
import argparse,json,struct
from elftools.elf.elffile import ELFFile
from keystone import Ks,KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN
from build_ap_extra_look_model import native_dispatch_windows
from ap_extra_look_indices import indexed_value_hooks,captured_base_hook
from ap_extra_look_editors import current_editor_hooks
from ap_extra_look_ui import ui_descriptor_hooks
from ap_extra_look_staged import staged_read_hooks,reset_record_hooks,reset_custom_hooks
from ap_extra_look_layout import LookLayout

PAGE=0x10000
KS=Ks(KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN)
def align(value,size=16):return (value+size-1)&~(size-1)
def asm(lines,address):
    if not lines:return b''
    # Keystone otherwise truncates out-of-range A64 branch displacements.
    for i,line in enumerate(lines):
        mnemonic=line.split()[0]
        bits=None
        if mnemonic in ['b','bl']:bits=27
        elif mnemonic.startswith('b.')or mnemonic in ['cbz','cbnz']:bits=20
        elif mnemonic in ['tbz','tbnz']:bits=15
        if bits is not None:
            operand=line.rsplit(',',1)[-1]if mnemonic in ['cbz','cbnz','tbz','tbnz']else line.split()[1]
            target=int(operand.strip().lstrip('#'),0);delta=target-(address+4*i)
            if delta%4 or not -(1<<bits)<=delta<(1<<bits):
                raise ValueError('AArch64 branch out of range at '+hex(address+4*i))
    return bytes(KS.asm(';'.join(lines),address)[0])


def link(raw,component,defaults,*,activate_slot7=False,_inverse_plan=False):
    raw=bytes(raw);elf=ELFFile(BytesIO(raw));module=ELFFile(BytesIO((component/'model.elf').read_bytes()))
    info=json.loads((component/'model.json').read_text());symbols=info['symbols'];layout=info['layout']
    slots=info.get('slots',7);counts=LookLayout(slots)
    families=len(layout['values']);field_bytes=families*32
    loads=[p for p in elf.iter_segments()if p['p_type']=='PT_LOAD']
    base=align(max(p['p_vaddr']+p['p_memsz']for p in loads),PAGE)
    phnum=elf['e_phnum']+2;prefix=align(phnum*56,256)
    mr=next(p for p in module.iter_segments()if p['p_type']=='PT_LOAD'and p['p_flags']==5)
    mw=next(p for p in module.iter_segments()if p['p_type']=='PT_LOAD'and p['p_flags']==6)
    if mr['p_vaddr']!=base+prefix or mw['p_vaddr']%PAGE:
        raise ValueError('Compile the model at '+hex(base+prefix)+' with a separate aligned data LOAD')
    if any(s.num_relocations()for s in module.iter_sections()if s['sh_type']=='SHT_RELA'):
        raise ValueError('Embedded model requires unresolved relocations')
    payload=bytearray(prefix);payload.extend(mr.data())
    native_enums=bool(info.get('native_enums'))
    bss_begin=align(mw['p_vaddr']+mw['p_memsz'])
    bss_end=bss_begin
    def reserve(size):
        nonlocal bss_end
        at=bss_end;bss_end=align(at+size);return at
    live_records=reserve(0x229e0+field_bytes)
    setting_records=reserve(0xfc60+field_bytes)
    def append(data,alignment=8):
        payload.extend(bytes((-len(payload))%alignment));at=base+len(payload);payload.extend(data);return at
    enum_marker=None;enum_marker_bytes=0;enum_targets={}
    if native_enums:
        source_address=layout['enum_sources'];source_bytes=layout['enum_source_count']*16
        source_segment=next(p for p in module.iter_segments()
            if p['p_type']=='PT_LOAD'and p['p_vaddr']<=source_address
            and source_address+source_bytes<=p['p_vaddr']+p['p_filesz'])
        source_data=source_segment.data()[source_address-source_segment['p_vaddr']:][:source_bytes]
        enum_sources=list(struct.iter_unpack('<2Q',source_data))
        if len(enum_sources)!=22:raise ValueError('Native Current Look island count differs')
        def original_bytes(address,size):
            segment=next(p for p in loads
                if p['p_vaddr']<=address and address+size<=p['p_vaddr']+p['p_filesz'])
            position=segment['p_offset']+address-segment['p_vaddr']
            return raw[position:position+size]
        def rule_bytes(pointer):
            if pointer==0:return None
            address,count=struct.unpack_from('<QI',original_bytes(pointer,16))
            return original_bytes(address,count*12)
        for n,(pointer,source)in enumerate(enum_sources):
            if struct.unpack('<I',original_bytes(pointer+12,4))[0]!=0x5f5:
                raise ValueError('Native Current Look island identity differs')
            values=struct.unpack('<20Q',original_bytes(source,160))
            if any(rule_bytes(value)!=rule_bytes(values[12])for value in values[13:18]):
                raise ValueError('Native custom-look rules differ between original slots')
            enum_targets[pointer]=(source,layout['enum_vectors']+n*429*8)
        enum_targets[0x5b874a8]=(0x421f1f8,layout['enum_ranges'])
        enum_marker_bytes=16+len(source_data)
        enum_marker=append(struct.pack('<4I',0x4e453741,2,2135,counts.extras)+source_data)
    mapping=defaults['mapping']
    if len(mapping)!=families:raise ValueError('Native model/default parameter-group count differs')
    constants_begin=align(base+len(payload),8)
    live_keys=append(struct.pack(f'<{families}I',*[r['live']['key']for r in mapping]))
    setting_keys=append(struct.pack(f'<{families}I',*[r['setting']['key']for r in mapping]))
    hooks_begin=align(base+len(payload),4)
    def emit(lines):
        address=align(base+len(payload),4)
        if callable(lines):lines=lines(address)
        return append(asm(lines,address),4)
    def ptr(reg,va):return [f'adrp {reg},{va&~4095}',f'add {reg},{reg},#{va&4095}']
    dynamic=elf.get_section_by_name('.dynamic')
    init_tag=next(i for i,t in enumerate(dynamic.iter_tags())if t.entry.d_tag=='DT_INIT')
    old_init=struct.unpack_from('<Q',raw,dynamic['sh_offset']+init_tag*16+8)[0]
    # Extra field storage exists before the native registry constructors run.
    # All original init arguments and the pre-capture binding dlopen are kept.
    boot_at=align(base+len(payload),4)
    boot_lines=['stp x29,x30,[sp,#-0x70]!','mov x29,sp',
        'stp x19,x20,[sp,#16]','stp x0,x1,[sp,#32]','stp x2,x3,[sp,#48]',
        'stp x4,x5,[sp,#64]','stp x6,x7,[sp,#80]',
        f'adrp x19,{boot_at&~4095}',f'mov w9,#{(boot_at&~4095)&65535}',
        f'movk w9,#{(boot_at&~4095)>>16},lsl #16','sub x19,x19,x9','mov x0,x19',
        *ptr('x1',live_keys),*ptr('x2',setting_keys),f'bl {symbols["a7look_model_init"]}',
        'ldp x0,x1,[sp,#32]','ldp x2,x3,[sp,#48]','ldp x4,x5,[sp,#64]','ldp x6,x7,[sp,#80]']
    init_call=boot_at+4*len(boot_lines)
    if -(1<<27)<=old_init-init_call<(1<<27):
        boot_lines.append(f'bl {old_init}')
    else:
        boot_lines.extend([*ptr('x16',old_init),'blr x16'])
    boot=emit(boot_lines+['ldp x19,x20,[sp,#16]','ldp x29,x30,[sp],#0x70','ret'])
    # Wrappers accept the original constructor's arguments. Old rows are read
    # after the system linker has relocated their pointers, then fields are added.
    registry=emit(['stp x29,x30,[sp,#-0x80]!','mov x29,sp',
        'stp x19,x20,[sp,#16]','stp x21,x22,[sp,#32]',
        'stp x0,x1,[sp,#48]','stp x2,x3,[sp,#64]','stp x4,x5,[sp,#80]','stp x6,x7,[sp,#96]',
        'mov x19,x9','mov x21,x10','sub x20,x2,x1','mov x0,x19','mov x2,x20',
        *ptr('x16',0x165d3e0),'blr x16',
        'blr x21','mov x1,x0','add x0,x19,x20',f'mov x2,#{field_bytes}',
        *ptr('x16',0x165d3e0),'blr x16',
        'ldp x0,x1,[sp,#48]','ldp x2,x3,[sp,#64]','ldp x4,x5,[sp,#80]','ldp x6,x7,[sp,#96]',
        'mov x1,x19','add x2,x19,x20',
        *([f'add x2,x2,#{field_bytes}']if field_bytes<4096 else
          [f'mov x16,#{field_bytes}','add x2,x2,x16']),
        'bl 0x2f3acfc',
        'ldp x19,x20,[sp,#16]','ldp x21,x22,[sp,#32]','ldp x29,x30,[sp],#0x80','ret'])
    live_wrapper=emit([*ptr('x9',live_records),*ptr('x10',symbols['a7look_model_live_fields']),f'b {registry}'])
    setting_wrapper=emit([*ptr('x9',setting_records),*ptr('x10',symbols['a7look_model_setting_fields']),f'b {registry}'])
    # Capture the extra mode fields before the original snapshot lock releases.
    snapshot_hook=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp','str x0,[sp,#16]',
        'mov x0,x19','mov x1,x27',f'bl {symbols["a7look_model_capture_native_setting"]}',
        'ldr x0,[sp,#16]','bl 0x2e068cc','ldp x29,x30,[sp],#0x20','ret'])
    mode_restore_hook=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp',
        'bl 0x2eb7244','str x0,[sp,#16]','mov x0,x20',
        f'bl {symbols["a7look_model_restore_native_setting"]}',
        'ldr x0,[sp,#16]','ldp x29,x30,[sp],#0x20','ret'])
    # MR copies its recalled mode into the ordinary mode-zero snapshot, then
    # saves mode zero. Keep the extra shadow fields in that same locked copy.
    mode_current_hook=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp','str x0,[sp,#16]',
        *ptr('x16',0x165d3e0),'blr x16','str x0,[sp,#24]',
        'ldr x0,[sp,#16]','mov x1,#0',f'bl {symbols["a7look_model_capture_native_setting"]}',
        'ldr x0,[sp,#24]','ldp x29,x30,[sp],#0x20','ret'])
    full_capture_hook=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp','str x0,[sp,#16]',
        'sub x0,x20,#0xb,lsl #12',f'bl {symbols["a7look_model_capture_full_setting"]}',
        'ldr x0,[sp,#16]','bl 0x2e068cc','ldp x29,x30,[sp],#0x20','ret'])
    full_restore_hook=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp',
        'bl 0x2eb7354','str x0,[sp,#16]','mov x0,x22','mov x1,x20',
        f'bl {symbols["a7look_model_restore_full_setting"]}',
        'ldr x0,[sp,#16]','ldp x29,x30,[sp],#0x20','ret'])
    # Extend the native common-exclusion constructor's input. Preserve its
    # eight argument registers and both original outgoing stack arguments.
    # The native constructor owns the deep copies and existing rule engine.
    exclusion_hook=emit(['sub sp,sp,#0x90','stp x29,x30,[sp,#16]','add x29,sp,#16',
        'stp x19,x20,[sp,#32]','stp x0,x1,[sp,#48]','stp x2,x3,[sp,#64]',
        'stp x4,x5,[sp,#80]','stp x6,x7,[sp,#96]',
        'ldp x9,x10,[sp,#0x90]','stp x9,x10,[sp]',
        'mov x0,x1','mov x1,x2',f'bl {symbols["a7look_model_extend_exclusions"]}',
        'mov x19,x0','mov x20,x1','ldp x0,x1,[sp,#48]','ldp x2,x3,[sp,#64]',
        'ldp x4,x5,[sp,#80]','ldp x6,x7,[sp,#96]',
        'mov x1,x19','mov x2,x20','bl 0x2508060',
        'ldp x19,x20,[sp,#32]','ldp x29,x30,[sp,#16]','add sp,sp,#0x90','ret'])
    value_hooks=indexed_value_hooks(emit,ptr,layout['values'],slots)
    captured_base=captured_base_hook(emit,slots)
    editor_hooks=current_editor_hooks(emit,ptr,layout,slots)
    ui_hooks=ui_descriptor_hooks(emit,ptr,layout,slots)
    staged_hooks=staged_read_hooks(emit,ptr,layout,slots)
    from ap_extra_look_scenes import scene_hooks
    scene=scene_hooks(emit,ptr,symbols,slots)
    from ap_extra_look_cached_editor import cached_editor_hooks
    cached_editor=cached_editor_hooks(emit,scene,slots)
    from ap_extra_look_remote import remote_hooks
    remote=remote_hooks(emit,ptr,layout,slots)
    from ap_extra_look_attributes import attribute_flag_guards,attribute_range_selector
    attribute_guards=attribute_flag_guards(emit,info['undefined_attribute'])
    attribute_ranges=attribute_range_selector(emit,ptr,layout)
    from ap_extra_look_full_settings import full_partial_hook,cold_live_hook,current_validation_hook,alternate_capture_hook
    partial_settings=full_partial_hook(emit,symbols,slots=slots)
    cold_live=cold_live_hook(emit,ptr,symbols,slots)
    current_validation=current_validation_hook(emit,symbols)
    alternate_partial=full_partial_hook(emit,symbols,alternate=True,slots=slots)
    alternate_validation=current_validation_hook(emit,symbols,alternate=True)
    alternate_capture=alternate_capture_hook(emit,symbols)
    from ap_extra_look_codec import codec_hooks
    codecs=codec_hooks(emit,ptr,symbols,slots)
    from ap_extra_look_menu import menu_hooks
    menu=menu_hooks(emit,symbols,layout,slots)
    reset_hooks=reset_record_hooks(emit,ptr,layout,slots)
    reset_custom=reset_custom_hooks(emit,slots)
    activation=None
    if activate_slot7:
        from ap_extra_look_activation import activation_hooks
        activation=activation_hooks(emit,slots)
    hooks_end=base+len(payload)
    if hooks_end>mw['p_vaddr']:raise ValueError('Model code reaches its writable LOAD')
    out=bytearray(raw);changes=[]
    def offset(va):
        p=next(p for p in loads if p['p_vaddr']<=va<p['p_vaddr']+p['p_filesz'])
        return p['p_offset']+va-p['p_vaddr']
    def patch(at,before,after):
        pos=offset(at)
        if not _inverse_plan and raw[pos:pos+len(before)]!=before or len(before)!=len(after):
            raise ValueError('AP model window differs at '+hex(at))
        out[pos:pos+len(after)]=after
        changes.append(dict(address=at,offset=pos,before=before.hex(),after=after.hex()))
    patch(captured_base['site'],asm([captured_base['original']],captured_base['site']),
          asm([f'b {captured_base["wrapper"]}'],captured_base['site']))
    for row in cached_editor:
        site=row['site']
        patch(site,asm([row['original']],site),asm([f'b {row["wrapper"]}'],site))
    for row in remote['copies']:
        site=row['site']
        patch(site,asm([row['original']],site),asm([f'bl {row["wrapper"]}'],site))
    for row in remote['reads']:
        site=row['site']
        patch(site,asm([row['original']],site),asm([f'b {row["wrapper"]}'],site))
    for row in remote['windows']:
        site=row['site']
        patch(site,asm([row['original']],site),asm([row['replacement']],site))
    if activation:
        for row in activation['rows']:
            site=row['site']
            patch(site,asm([row['original']],site),asm([f'b {row["wrapper"]}'],site))
    for w in native_dispatch_windows(raw,layout['operations'],maximum=info['extra_attributes'][-1],notices=layout['notices'],flags=layout['flag_table'],_inverse_plan=_inverse_plan):
        patch(w['address'],bytes.fromhex(w['before']),bytes.fromhex(w['after']))
    patch(0x2e0f0d0,asm(['bl 0x2e068cc'],0x2e0f0d0),asm([f'bl {snapshot_hook}'],0x2e0f0d0))
    patch(0x2ec20d0,asm(['bl 0x2eb7244'],0x2ec20d0),asm([f'bl {mode_restore_hook}'],0x2ec20d0))
    patch(0x2f3a7c8,asm(['bl 0x165d3e0'],0x2f3a7c8),asm([f'bl {mode_current_hook}'],0x2f3a7c8))
    patch(0x2e16cd8,asm(['bl 0x2e068cc'],0x2e16cd8),asm([f'bl {full_capture_hook}'],0x2e16cd8))
    patch(0x2ee1a74,asm(['bl 0x2eb7354'],0x2ee1a74),asm([f'bl {full_restore_hook}'],0x2ee1a74))
    site=cold_live['site']
    patch(site,asm([f'bl {cold_live["original"]}'],site),asm([f'bl {cold_live["wrapper"]}'],site))
    site=current_validation['site']
    patch(site,asm([current_validation['original']],site),asm([f'b {current_validation["wrapper"]}'],site))
    site=alternate_validation['site']
    patch(site,asm([alternate_validation['original']],site),asm([f'b {alternate_validation["wrapper"]}'],site))
    site=alternate_capture['site']
    patch(site,asm([f'bl {alternate_capture["original"]}'],site),asm([f'bl {alternate_capture["wrapper"]}'],site))
    for row in partial_settings['mask_windows']:
        site=row['site'];patch(site,asm([row['before']],site),asm([row['after']],site))
    site=partial_settings['site']
    patch(site,asm([partial_settings['original']],site),asm([f'b {partial_settings["wrapper"]}'],site))
    site=alternate_partial['site']
    patch(site,asm([alternate_partial['original']],site),asm([f'b {alternate_partial["wrapper"]}'],site))
    for row in codecs['rows']+codecs['copies']:
        site=row['site'];patch(site,asm([f'bl {row["original"]}'],site),asm([f'bl {row["wrapper"]}'],site))
    row=codecs['backup'];site=row['site']
    patch(site,asm([f'bl {row["original"]}'],site),asm([f'bl {row["wrapper"]}'],site))
    stack=codecs['stack']
    patch(0x2e0b524,asm(['stp x29,x30,[sp,#-0x40]!'],0x2e0b524),
          asm([f'b {stack["capture_generic"]}'],0x2e0b524))
    patch(0x2f488a4,asm(['stp x29,x30,[sp,#-0x60]!'],0x2f488a4),
          asm([f'b {stack["import_generic"]}'],0x2f488a4))
    for name,original in [('capture',0x2e0b524),('import',0x2f488a4)]:
        site=stack['native_'+name+'_call']
        patch(site,asm([f'bl {original}'],site),asm([f'bl {stack[name+"_stack"]}'],site))
    for row in stack['frame_windows']:
        site=row['site'];patch(site,asm([row['before']],site),asm([row['after']],site))
    validation=codecs['validation']
    for row in validation['entries']:
        site=row['site'];patch(site,asm([row['before']],site),asm([f'b {row["wrapper"]}'],site))
    for row in validation['internal_calls']:
        site=row['site'];patch(site,asm([f'bl {row["original"]}'],site),asm([f'bl {row["wrapper"]}'],site))
    for name in ['final_validation','selected_repair']:
        row=validation[name];site=row['site']
        patch(site,asm([row['before']],site),asm([f'b {row["wrapper"]}'],site))
    for row in validation['mask_windows']:
        site=row['site'];patch(site,asm([row['before']],site),asm([row['after']],site))
    for row in editor_hooks:
        site=row['site']
        patch(site,asm([f'bl {row["getter"]}'],site),asm([f'bl {row["wrapper"]}'],site))
    for row in ui_hooks:
        site=row['site'];before=asm(row['original'],site)
        branch='b'if row.get('shared_availability')else'bl'
        after=asm([f'{branch} {row["wrapper"]}']+['nop']*(len(before)//4-1),site)
        patch(site,before,after)
    for row in staged_hooks:
        site=row['site']
        patch(site,asm([row['original']],site),asm([f'b {row["wrapper"]}'],site))
    for row in reset_hooks:
        site=row['prepare_site']
        patch(site,asm([f'bl {row["getter"]}'],site),asm([f'bl {row["prepare"]}'],site))
        site=row['finish_site']
        patch(site,asm([f'bl {row["finish"]}'],site),asm([f'bl {row["finalize"]}'],site))
    for row in reset_custom:
        site=row['site']
        patch(site,asm([row['original']],site),asm([f'b {row["wrapper"]}'],site))
    for row in attribute_guards:
        site=row['site']
        patch(site,asm([row['original']],site),asm([f'b {row["wrapper"]}'],site))
    patch(0x28bbccc,asm(['mov w2,#0x379c'],0x28bbccc),
          asm([f'mov w2,#{max(info["extra_attributes"])}'],0x28bbccc))
    site=attribute_ranges['site']
    patch(site,asm(attribute_ranges['original'],site),
          asm([f'b {attribute_ranges["wrapper"]}','nop'],site))
    title=menu['seventh_label_hook'];site=title['site']
    patch(site,asm([title['original']],site),asm([f'b {title["wrapper"]}'],site))
    # The retained native entry owns the frame and previously skipped the
    # added label hook by branching straight to its original continuation.
    # Route that actual caller through the new-slot decision as well.
    patch(0x1b5cd7c,asm(['b 0x3528840'],0x1b5cd7c),
          asm(['b 0x352883c'],0x1b5cd7c))
    status=menu['seventh_status_icon_hook'];site=status['site']
    patch(site,asm([status['original']],site),asm([f'b {status["wrapper"]}'],site))
    for instance in scene['instances']:
        site=instance['capture_site']
        patch(site,asm([f'bl {instance["original_capture"]}'],site),
              asm([f'bl {instance["capture"]}'],site))
        site=instance['converter_site']
        patch(site,asm([f'bl {instance["converter"]}'],site),
              asm([f'bl {instance["converter_wrapper"]}'],site))
    for row in scene['reads']+scene['B_reads']:
        patch(row['site'],asm([row['original']],row['site']),
              asm([f'b {row["wrapper"]}'],row['site']))
    patch(scene['custom_site'],asm(['cmp w1,#5'],scene['custom_site']),
          asm([f'b {scene["custom"]}'],scene['custom_site']))
    patch(scene['primary_site'],asm(['cmp w0,#5'],scene['primary_site']),
          asm([f'b {scene["primary"]}'],scene['primary_site']))
    # Native factories use the existing fixed presenter pools. No heap
    # allocation occurs on this path; retain the original prefix and update
    # this presenter's own sized destructor to its extended logical size.
    for owner in scene['owners']:
        site=owner['sized_delete_site'];old_size=owner['prefix'];new_size=owner['new_size']
        old=[f'mov x1,#{old_size&65535}'];new=[f'mov x1,#{new_size&65535}']
        if old_size>>16:
            old.append(f'movk x1,#{old_size>>16},lsl #16')
            new.append(f'movk x1,#{new_size>>16},lsl #16')
        elif new_size>>16:raise ValueError('Extended small presenter needs a larger size instruction window')
        patch(site,asm(old,site),asm(new,site))
    # Retain the actual native logger: its format table was the same size as
    # the original attribute namespace. Extend its table/count relocation,
    # rather than letting new attributes index the following string block.
    journal_relocations=[];menu_relocations=[];enum_relocations=[]
    relocation_targets={**enum_targets,
        0x5b7fa90:(0x502ba98,layout['journal_formats']),
        0x5b9cb10:(0x50d8d80,layout['journal_count']),
        menu['info_pointer_site']:(menu['original_items_address'],menu['items_address'])}
    for section in elf.iter_sections():
        if section['sh_type']!='SHT_RELA':continue
        # Nearly half a million entries: unpack the raw table, not one object per row.
        for i,(pointer,info_word,addend) in enumerate(struct.iter_unpack('<QQq',section.data())):
            expected=relocation_targets.get(pointer)
            if expected is None:continue
            if info_word&0xffffffff!=1027 or addend!=expected[0]:
                raise ValueError('Native table relocation differs')
            position=section['sh_offset']+i*section['sh_entsize']+16
            struct.pack_into('<q',out,position,expected[1])
            row=dict(pointer=pointer,before=expected[0],after=expected[1],offset=position)
            if pointer in enum_targets:enum_relocations.append(row)
            elif pointer==menu['info_pointer_site']:menu_relocations.append(row)
            else:journal_relocations.append(row)
    if len(journal_relocations)!=2:raise ValueError('Native journal table/count relocation missing')
    if len(enum_relocations)!=len(enum_targets):raise ValueError('Native enum island relocation missing')
    if len(menu_relocations)!=1:raise ValueError('Native Creative Look item-array relocation missing')
    at=menu['info_count_site']
    patch(at,struct.pack('<I',menu['original_menu_items']),struct.pack('<I',menu['menu_items']))
    journal_end=counts.attribute_count*16+8
    journal_page,journal_offset=divmod(journal_end,4096)
    journal_site=0x36e8028
    patch(journal_site,
          asm(['add x0,x0,#0x37,lsl #12','add x0,x0,#0x9d8'],journal_site),
          asm([f'add x0,x0,#{journal_page},lsl #12',
               f'add x0,x0,#{journal_offset}'],journal_site))
    # These early constructors cannot BL to the new range directly. Declare
    # two tiny veneers in the ELF alignment gap and extend its original RX LOAD.
    text=next(p for p in loads if p['p_flags']==5)
    veneer_begin=align(text['p_vaddr']+text['p_filesz'],4);veneer_bytes=bytearray()
    for call,target,original in ([(0x170d864,live_wrapper,0x2f3acfc),
                                 (0x170d8b0,setting_wrapper,0x2f3acfc),
                                 (0x16e02a4,exclusion_hook,0x2508060),
                                 (codecs['registration_site'],codecs['registration'],0x301ed1c)]+
                                ([(0x16b6d30,symbols['a7look_model_register_enums'],0x247ad5c)]if native_enums else [])+
                                [(row['site'],row['wrapper'],row['original'])for row in menu['entries']]):
        island=veneer_begin+len(veneer_bytes)
        veneer_bytes.extend(asm([*ptr('x16',target),'br x16'],island))
        patch(call,asm([f'bl {original}'],call),asm([f'bl {island}'],call))
    for row in value_hooks:
        site=row['site'];target=row['wrapper']
        if not -(1<<27)<=target-site<(1<<27):
            island=veneer_begin+len(veneer_bytes)
            # Both legs fit B/BL range. A plain B preserves every register and
            # the caller's LR; no scratch register is borrowed by the veneer.
            veneer_bytes.extend(asm([f'b {target}'],island))
            row['veneer']=island;target=island
        patch(site,asm([f'bl {row["getter"]}',row['original_load']],site),
              asm([f'bl {target}','nop'],site))
    veneer_file=text['p_offset']+veneer_begin-text['p_vaddr']
    next_file=min(p['p_offset']for p in loads if p['p_offset']>text['p_offset'])
    if veneer_file+len(veneer_bytes)>next_file:raise ValueError('No ELF-owned RX gap for constructor veneers')
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS'and s['sh_size']and s['sh_offset']<veneer_file+len(veneer_bytes)and s['sh_offset']+s['sh_size']>veneer_file:
            raise ValueError('Constructor veneer overlaps section '+s.name)
    if any(raw[veneer_file:veneer_file+len(veneer_bytes)]):raise ValueError('RX alignment gap is occupied')
    out[veneer_file:veneer_file+len(veneer_bytes)]=veneer_bytes
    struct.pack_into('<Q',out,dynamic['sh_offset']+init_tag*16+8,boot)
    rx_offset=align(len(out),PAGE)
    rw_offset=rx_offset+mw['p_vaddr']-base
    if rx_offset+len(payload)>rw_offset:raise ValueError('New RX file range overlaps RW data')
    out.extend(bytes(rw_offset+mw['p_filesz']-len(out)))
    out[rx_offset:rx_offset+len(payload)]=payload
    out[rw_offset:rw_offset+mw['p_filesz']]=mw.data()
    headers=[]
    for p in elf.iter_segments():
        # Preserve numeric unknown segment kinds by copying the original bytes.
        index=len(headers);encoded=raw[elf['e_phoff']+index*56:elf['e_phoff']+(index+1)*56]
        values=list(struct.unpack('<II6Q',encoded))
        if p['p_type']=='PT_LOAD'and p['p_flags']==5:
            size=veneer_file+len(veneer_bytes)-p['p_offset'];values[5]=values[6]=size
        if p['p_type']=='PT_PHDR':values[2:7]=[rx_offset,base,base,phnum*56,phnum*56]
        headers.append(values)
    headers += [[1,5,rx_offset,base,base,len(payload),len(payload),PAGE],
                [1,6,rw_offset,mw['p_vaddr'],mw['p_vaddr'],mw['p_filesz'],bss_end-mw['p_vaddr'],PAGE]]
    encoded_headers=b''.join(struct.pack('<II6Q',*h)for h in headers)
    out[rx_offset:rx_offset+len(encoded_headers)]=encoded_headers
    struct.pack_into('<Q',out,0x20,rx_offset);struct.pack_into('<H',out,0x38,phnum)
    # Retain every original section index and add explicit owned-code sections.
    shsize=elf['e_shentsize'];sections=[raw[elf['e_shoff']+i*shsize:elf['e_shoff']+(i+1)*shsize]for i in range(elf['e_shnum'])]
    names=bytearray(elf.get_section(elf['e_shstrndx']).data())
    def section(name,kind,flags,va,pos,size,alignment=8):
        name_at=len(names);names.extend(name.encode()+b'\0')
        sections.append(struct.pack('<II4QII2Q',name_at,kind,flags,va,pos,size,0,0,alignment,0))
    section('.a7look.phdr',1,2,base,rx_offset,len(encoded_headers))
    if native_enums:
        section('.a7look.enums',1,2,enum_marker,rx_offset+enum_marker-base,enum_marker_bytes,4)
    for name in ['.text','.rodata']:
        s=module.get_section_by_name(name)
        if s and s['sh_size']:section('.a7look.model'+name,1,int(s['sh_flags']),s['sh_addr'],rx_offset+s['sh_addr']-base,s['sh_size'],s['sh_addralign'])
    section('.a7look.keys',1,2,constants_begin,rx_offset+constants_begin-base,hooks_begin-constants_begin,4)
    section('.a7look.hooks',1,6,hooks_begin,rx_offset+hooks_begin-base,hooks_end-hooks_begin,4)
    section('.a7look.veneers',1,6,veneer_begin,veneer_file,len(veneer_bytes),4)
    section('.a7look.data',1,3,mw['p_vaddr'],rw_offset,mw['p_filesz'])
    section('.a7look.bss',8,3,mw['p_vaddr']+mw['p_filesz'],rw_offset+mw['p_filesz'],bss_end-(mw['p_vaddr']+mw['p_filesz']))
    names_offset=align(len(out),8);out.extend(bytes(names_offset-len(out)));out.extend(names)
    old_names=list(struct.unpack('<II4QII2Q',sections[elf['e_shstrndx']]))
    old_names[4]=names_offset;old_names[5]=len(names);sections[elf['e_shstrndx']]=struct.pack('<II4QII2Q',*old_names)
    section_offset=align(len(out),8);out.extend(bytes(section_offset-len(out)));out.extend(b''.join(sections))
    struct.pack_into('<Q',out,0x28,section_offset);struct.pack_into('<H',out,0x3c,len(sections))
    return bytes(out),dict(status='AP_COMPONENT_IMAGE_LINKED',camera_io=False,AP_ELF_integration=True,
        original_DT_INIT=old_init,new_DT_INIT=boot,component=info,
        slots=slots,new_RX=dict(offset=rx_offset,address=base,bytes=len(payload)),
        new_RW=dict(offset=rw_offset,address=mw['p_vaddr'],file_bytes=mw['p_filesz'],memory_bytes=bss_end-mw['p_vaddr']),
        registry_wrappers=dict(common=registry,live=live_wrapper,setting=setting_wrapper),
        registry_storage=dict(live=live_records,setting=setting_records),
        veneers=dict(address=veneer_begin,offset=veneer_file,bytes=veneer_bytes.hex()),
        keys=dict(live=live_keys,setting=setting_keys),native_windows=changes,
        PHDR=dict(offset=rx_offset,count=phnum,address=base),
        native_enum_dictionary_extended=native_enums,
        native_enum_constructor_site=0x16b6d30 if native_enums else None,
        native_enum_relocations=enum_relocations,
        original_model_arrays_retained=True,extra_notifier_hooks_pending=False,
        extra_notifier_table=True,native_notice_execution_verified=False,
        original_file_bytes=len(raw),new_file_bytes=len(out),
        menu_slot7_activation=activate_slot7,global_raw19_index_hook=activate_slot7,
        cold_live_uses_existing_full_snapshot=True,MR_hook='native mode snapshot/write/primary restore hooks; full event verification pending',
        native_mode_hooks=dict(snapshot=dict(site=0x2e0f0d0,wrapper=snapshot_hook),
            store=codecs['backup'],
            restore=dict(site=0x2ec20d0,wrapper=mode_restore_hook),
            current_copy=dict(site=0x2f3a7c8,wrapper=mode_current_hook)),
        indexed_value_pairs=value_hooks,
        native_captured_base_hook=captured_base,
        native_cached_editor_hooks=cached_editor,
        native_remote_snapshot_hooks=remote,
        native_slot7_activation=activation,
        current_editor_hooks=editor_hooks,
        native_UI_descriptor_hooks=ui_hooks,
        native_staged_read_hooks=staged_hooks,native_reset_record_hooks=reset_hooks,
        native_reset_custom_hooks=reset_custom,
        native_scene_hooks=scene,
        native_undefined_attribute=info['undefined_attribute'],
        native_attribute_flag_guards=attribute_guards,
        native_attribute_ranges=attribute_ranges,
        native_full_settings_hooks=dict(capture=dict(site=0x2e16cd8,wrapper=full_capture_hook,
            native_entry=0x2e0f0e4,before_original_unlock=True),
            restore=dict(site=0x2ee1a74,wrapper=full_restore_hook,native_entry=0x2ecf23c,
                same_original_context=True),owners=[0x8894a78,0x88bad88],
            partial_update=partial_settings,export_import=codecs,cold_live=cold_live,
            current_validation=current_validation,
            alternate_snapshot=dict(capture=alternate_capture,partial_update=alternate_partial,
                validation=alternate_validation,fields=layout['alternate_fields'])),
        native_permission_hooks=dict(common_map_site=0x16e02a4,wrapper=exclusion_hook,
            original_constructor=0x2508060,original_input_rows=1106,
            original_distinct_keys=1100,new_distinct_keys=1100+9*counts.extras,extra_rule_families=[0,3,4,5,6,7,8,9,10],
            original_inputs_retained=True,native_deep_copy=True),
        native_journal_relocations=journal_relocations,
        native_journal_attribute_count=max(info['extra_attributes'])+1,
        native_menu_hooks=menu,native_menu_relocations=menu_relocations,
        indexed_value_remaining='whole card-file orchestration,full-setting mask transitions,productionUI/menu/CP remain',
        CP_integration=False,
        publication=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--ap',type=Path,required=True)
    p.add_argument('--component',type=Path,required=True);p.add_argument('--defaults-report',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--activate-slot7',action='store_true');a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    raw,report=link(a.ap.read_bytes(),a.component,json.loads(a.defaults_report.read_text()),activate_slot7=a.activate_slot7)
    (a.output/'appFw.so').write_bytes(raw)
    (a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k not in ['component','native_windows','indexed_value_pairs','current_editor_hooks','native_UI_descriptor_hooks','native_staged_read_hooks','native_reset_record_hooks','native_reset_custom_hooks','native_scene_hooks']},indent=2))
