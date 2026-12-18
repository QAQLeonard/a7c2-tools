"""Append actual native keys and bind each original mode codec invocation."""


def codec_hooks(emit,ptr,symbols,slots=7):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    registration=emit(['stp x29,x30,[sp,#-0x30]!','mov x29,sp','str x0,[sp,#16]',
        'bl 0x301ed1c','str x0,[sp,#24]','ldr x0,[sp,#16]',
        f'bl {symbols["a7look_model_register_codec"]}',
        'ldr x0,[sp,#24]','ldp x29,x30,[sp],#0x30','ret'])
    rows=[]
    for site,original,importing in [(0x2f48484,0x2e91468,0),(0x2f5581c,0x2ecd7d0,1)]:
        wrapper=emit(['stp x29,x30,[sp,#-0x30]!','mov x29,sp',
            'stp x0,x1,[sp,#16]','str x2,[sp,#32]',
            'mov x16,#0x2070','sub x0,x21,x16',f'mov w1,#{importing}',
            'mov x2,x27'if importing else'mov x2,#0',
            f'bl {symbols["a7look_model_bind_codec"]}',
            'ldp x0,x1,[sp,#16]','ldr x2,[sp,#32]',f'bl {original}',
            'ldp x29,x30,[sp],#0x30','ret'])
        rows.append(dict(site=site,original=original,wrapper=wrapper,importing=bool(importing),
            snapshot_root='originalX21-0x2070',original_codec_retained=True))
    copies=[]
    for site in [0x2f55944,0x2f55c74,0x2f8487c]:
        wrapper=emit(['stp x29,x30,[sp,#-0x30]!','mov x29,sp',
            'stp x0,x1,[sp,#16]',*ptr('x16',0x165d3e0),'blr x16','str x0,[sp,#32]',
            'ldp x0,x1,[sp,#16]',f'bl {symbols["a7look_model_copy_setting"]}',
            'ldr x0,[sp,#32]','ldp x29,x30,[sp],#0x30','ret'])
        copies.append(dict(site=site,wrapper=wrapper,original=0x165d3e0,
            original_copy_bytes=0x2074,extra_fields_copied_in_same_owner_operation=True))
    # The native Backup mode writer iterates the same enlarged catalog.
    # Bind the captured mode source before that loop; do not supplement its
    # writes with a second manual save of the same eleven property keys.
    backup=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp',
        'bl 0x2f3b3f8','str x0,[sp,#16]','mov x16,#0x2070',
        'sub x0,x21,x16','mov w1,#2','mov x2,#0',f'bl {symbols["a7look_model_bind_codec"]}',
        'ldr x0,[sp,#16]','ldp x29,x30,[sp],#0x20','ret'])
    return dict(registration_site=0x170d938,registration=registration,
        original_constructor=0x301ed1c,original_rows=1061,added_rows=config.fields,
        rows=rows,copies=copies,stack=stack_import_hooks(emit,slots),
        validation=validation_hooks(emit,symbols,slots),
        backup=dict(site=0x2f62e28,wrapper=backup,original=0x2f3b3f8,
            original_Backup_iteration=True,manual_duplicate_store=False),
        actual_existing_property_keys=True,native_format_unchanged=True,
        snapshot_owners='13 originalmode records,13 nativeindexedtemporaries including2F84894 bulkimport,andexplicit2F559D0stackowner')


def stack_import_hooks(emit,slots=7):
    from ap_extra_look_layout import LookLayout,align
    config=LookLayout(slots);extra=align(config.value_bytes,16)
    """Carry one declared stack record explicitly through original functions.

    Exact audits establish that original capture2e0b524 and import2f488a4
    never use x27. Generic entries save it, pass no extra stack record and
    restore it. These two concrete file-import calls supply their own tail;
    no address map, generation or data-format marker is introduced.
    """
    capture_body=emit(['stp x29,x30,[sp,#-0x40]!','b 0x2e0b528'])
    import_body=emit(['stp x29,x30,[sp,#-0x60]!','b 0x2f488a8'])
    def entry(body,stack):
        return emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp','str x27,[sp,#16]',
            *(['mov x16,#0x2074','add x27,x0,x16']if stack else['mov x27,#0']),
            f'bl {body}','ldr x27,[sp,#16]','ldp x29,x30,[sp],#0x20','ret'])
    return dict(native_file_entry=0x2f559d0,native_capture_entry=0x2e0b524,
        native_import_entry=0x2f488a4,capture_body=capture_body,import_body=import_body,
        capture_generic=entry(capture_body,False),import_generic=entry(import_body,False),
        capture_stack=entry(capture_body,True),import_stack=entry(import_body,True),
        native_capture_call=0x2f55a98,native_import_call=0x2f55aa8,
        original_snapshot_bytes=0x2074,stack_extra_bytes=config.value_bytes,
        old_frame_bytes=0x2150,new_frame_bytes=0x2150+extra,
        original_local_offsets_retained=True,new_flags_or_format=False,
        capture_at_original_locked_snapshot_hook=True,
        frame_windows=[dict(site=0x2f559d4,before='sub sp,sp,#0xf0',after=f'sub sp,sp,#{hex(0xf0+extra)}'),
                       dict(site=0x2f55d54,before='add sp,sp,#0xf0',after=f'add sp,sp,#{hex(0xf0+extra)}')])


def validation_hooks(emit,symbols,slots=7):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    """Extend the original range-mask/repair path, including its stack owner.

    Native validation, repair and their parent use no x28. These wrappers
    carry only the explicit2F559D0 companion in that callee-saved register;
    generic entry points clear it and preserve the caller's original x28.
    """
    definitions=[('validate',0x2e2232c,'stp x29,x30,[sp,#-0x50]!'),
                 ('repair',0x2e1b074,'stp x29,x30,[sp,#-0x70]!'),
                 ('parent',0x2e2e380,'sub sp,sp,#3,lsl #12')]
    entries=[]
    for name,site,first in definitions:
        body=emit([first,f'b {site+4}'])
        generic=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp',
            'str x28,[sp,#16]','mov x28,#0',f'bl {body}',
            'ldr x28,[sp,#16]','ldp x29,x30,[sp],#0x20','ret'])
        entries.append(dict(name=name,site=site,before=first,body=body,wrapper=generic))
    bodies={r['name']:r['body']for r in entries}
    stack=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp','str x28,[sp,#16]',
        'mov x16,#0x2074','add x28,x0,x16',f'bl {bodies["parent"]}',
        'ldr x28,[sp,#16]','ldp x29,x30,[sp],#0x20','ret'])
    validation=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp',
        'mov x0,x21','mov w1,w22','mov x2,x20','mov x3,x28',
        f'bl {symbols["a7look_model_validate_setting"]}','and w19,w19,w0',
        'mov w0,w19','ldp x29,x30,[sp],#0x20','b 0x2e2e368'])
    # The repair routine advances x21 by0x3000 and finally overwrites it
    # with a flag byte. Extend its work before that overwrite, under its
    # existing lock. Caller-saved registers and condition flags are retained.
    repair=emit(['sub sp,sp,#0xb0','stp x29,x30,[sp]',
        'stp x0,x1,[sp,#16]','stp x2,x3,[sp,#32]','stp x4,x5,[sp,#48]',
        'stp x6,x7,[sp,#64]','stp x8,x9,[sp,#80]','stp x10,x11,[sp,#96]',
        'stp x12,x13,[sp,#112]','stp x14,x15,[sp,#128]','stp x16,x17,[sp,#144]',
        'mrs x16,nzcv','str x16,[sp,#160]',
        'mov x0,x20','sub x1,x21,#3,lsl #12','mov x2,x28',
        f'bl {symbols["a7look_model_repair_setting"]}','orr w19,w19,w0',
        'ldr x16,[sp,#160]','msr nzcv,x16',
        'ldp x0,x1,[sp,#16]','ldp x2,x3,[sp,#32]','ldp x4,x5,[sp,#48]',
        'ldp x6,x7,[sp,#64]','ldp x8,x9,[sp,#80]','ldp x10,x11,[sp,#96]',
        'ldp x12,x13,[sp,#112]','ldp x14,x15,[sp,#128]','ldp x16,x17,[sp,#144]',
        'ldp x29,x30,[sp]','add sp,sp,#0xb0',
        'ldrb w21,[x21,#0x40d]','b 0x2e222f0'])
    return dict(entries=entries,internal_calls=[
        dict(site=0x2e2e3c8,original=0x2e2232c,wrapper=bodies['validate']),
        dict(site=0x2e2e3e4,original=0x2e1b074,wrapper=bodies['repair']),
        dict(site=0x2f55b20,original=0x2e2e380,wrapper=stack)],
        final_validation=dict(site=0x2e2e364,before='mov w0,w19',wrapper=validation),
        selected_repair=dict(site=0x2e222ec,before='ldrb w21,[x21,#0x40d]',wrapper=repair),
        mask_windows=[dict(site=at,before=before,
            after=after if slots==7 else config.mask_instruction(before))for at,before,after in [
            (0x2e2e384,'mov x2,#0x379d','mov x2,#0x37a9'),
            (0x2e2e388,'sub sp,sp,#0x7a0','sub sp,sp,#0x7b0'),
            (0x2e2e3fc,'add sp,sp,#0x7a0','add sp,sp,#0x7b0'),
            (0x2f55844,'sub sp,sp,#0x7b0','sub sp,sp,#0x7c0'),
            (0x2f5598c,'add sp,sp,#0x7b0','add sp,sp,#0x7c0'),
            (0x2f559a0,'mov x2,#0x379d','mov x2,#0x37a9'),
            (0x2e31918,'sub sp,sp,#0x7a0','sub sp,sp,#0x7b0'),
            (0x2e319e4,'add sp,sp,#0x7a0','add sp,sp,#0x7b0'),
            (0x2e31948,'mov x2,#0x379d','mov x2,#0x37a9')]],
        original_native_validation_and_repair=True,new_mask_producer=True,
        original_compatibility_table_unchanged=True)
