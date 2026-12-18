"""Keep actual native partial-setting mask owners large enough for new fields."""

MASK_WINDOWS=(
    (0x2e4b2e4,'sub sp,sp,#0x7a0','sub sp,sp,#0x7b0'),
    (0x2e4b324,'add sp,sp,#0x7a0','add sp,sp,#0x7b0'),
    (0x2e4b338,'mov x2,#0x379d','mov x2,#0x37a9'),
    (0x2e5bfd0,'sub sp,sp,#0x7a0','sub sp,sp,#0x7b0'),
    (0x2e5c010,'add sp,sp,#0x7a0','add sp,sp,#0x7b0'),
    (0x2e5c024,'mov x2,#0x379d','mov x2,#0x37a9'),
    (0x2e5c0a8,'sub sp,sp,#0x7a0','sub sp,sp,#0x7b0'),
    (0x2e6f380,'add sp,sp,#0x7a0','add sp,sp,#0x7b0'),
    (0x2e5c0a4,'mov x2,#0x379d','mov x2,#0x37a9'),
    (0x2e6f390,'sub sp,sp,#0x7a0','sub sp,sp,#0x7b0'),
    (0x2e8ae00,'add sp,sp,#0x7a0','add sp,sp,#0x7b0'),
    (0x2e6f38c,'mov x2,#0x379d','mov x2,#0x37a9'),
)


def full_partial_hook(emit,symbols,*,alternate=False,slots=7):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    # The native2e5bf48 has advanced x20 by0x3000 for its final fields.
    # Recover the original mask before next LDRB consumes it into w20;
    # the unlock epilogue is too late to recover that pointer.
    site=0x2e4b298 if alternate else 0x2e5bf84
    function='a7look_model_update_alternate_setting'if alternate else'a7look_model_update_full_setting'
    wrapper=emit(['sub sp,sp,#0xb0','stp x29,x30,[sp]','mov x29,sp',
        'stp x0,x1,[sp,#16]','stp x2,x3,[sp,#32]','stp x4,x5,[sp,#48]',
        'stp x6,x7,[sp,#64]','stp x8,x9,[sp,#80]','stp x10,x11,[sp,#96]',
        'stp x12,x13,[sp,#112]','stp x14,x15,[sp,#128]','stp x16,x17,[sp,#144]',
        'mrs x16,nzcv','str x16,[sp,#160]','sub x0,x20,#3,lsl #12',
        f'bl {symbols[function]}',
        'orr w19,w19,w0','ldr x16,[sp,#160]','msr nzcv,x16',
        'ldp x0,x1,[sp,#16]','ldp x2,x3,[sp,#32]','ldp x4,x5,[sp,#48]',
        'ldp x6,x7,[sp,#64]','ldp x8,x9,[sp,#80]','ldp x10,x11,[sp,#96]',
        'ldp x12,x13,[sp,#112]','ldp x14,x15,[sp,#128]','ldp x16,x17,[sp,#144]',
        'ldp x29,x30,[sp]','add sp,sp,#0xb0','ldrb w20,[x20,#0x716]',f'b {site+4}'])
    return dict(site=site,wrapper=wrapper,original='ldrb w20,[x20,#0x716]',
        native_entry=0x2e3ee4c if alternate else 0x2e4b3b4,original_parent_lock=True,
        updates_selected_main_shadow=not alternate,updates_selected_alternate_shadow=alternate,
        deferred_shadow_unchanged=True,mask_required_bytes=config.attribute_count,
        mask_windows=[]if alternate else[dict(site=at,before=before,
            after=after if slots==7 else config.mask_instruction(before))for at,before,after in MASK_WINDOWS],
        new_field_mask_production_transitions=False)


def cold_live_hook(emit,ptr,symbols,slots=7):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    # The original reader clears only its declared BC50-byte current snapshot.
    # Its additional fields have the same owner and must clear in this same
    # operation; the native Backup reader/full-apply then need no extra step.
    wrapper=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp',
        *ptr('x16',0x165d270),'blr x16','str x0,[sp,#16]',
        f'bl {symbols["a7look_model_clear_live_setting"]}',
        'ldr x0,[sp,#16]','ldp x29,x30,[sp],#0x20','ret'])
    return dict(site=0x2e8cba4,original=0x165d270,wrapper=wrapper,
        native_reader=0x2e8cb70,native_current_snapshot=0x8894a78,
        original_clear_bytes=0xbc50,extra_clear_bytes=config.value_bytes,
        original_backup_reader_and_full_apply=True,manual_load_saved_call=False,
        additional_shadow_buffer=False,deferred_unchanged=True)


def current_validation_hook(emit,symbols,*,alternate=False):
    # The current-snapshot validator's last native range result is in w0;
    # w19 accumulates earlier results. Append eleven checks before that last
    # TST so either old or added failures use the same original mask repair.
    site=0x2e6f334 if alternate else 0x2e8adbc
    function='a7look_model_validate_alternate_setting'if alternate else'a7look_model_validate_current_full_setting'
    wrapper=emit(['sub sp,sp,#0xa0','stp x29,x30,[sp]',
        'stp x0,x1,[sp,#16]','stp x2,x3,[sp,#32]','stp x4,x5,[sp,#48]',
        'stp x6,x7,[sp,#64]','stp x8,x9,[sp,#80]','stp x10,x11,[sp,#96]',
        'stp x12,x13,[sp,#112]','stp x14,x15,[sp,#128]','stp x16,x17,[sp,#144]',
        'add x0,x29,#0x50','mov w1,w20',
        f'bl {symbols[function]}',
        'and w19,w19,w0',
        'ldp x0,x1,[sp,#16]','ldp x2,x3,[sp,#32]','ldp x4,x5,[sp,#48]',
        'ldp x6,x7,[sp,#64]','ldp x8,x9,[sp,#80]','ldp x10,x11,[sp,#96]',
        'ldp x12,x13,[sp,#112]','ldp x14,x15,[sp,#128]','ldp x16,x17,[sp,#144]',
        'ldp x29,x30,[sp]','add sp,sp,#0xa0','tst w0,#0xff',f'b {site+4}'])
    return dict(site=site,wrapper=wrapper,original='tst w0,#0xff',
        native_validator=0x2e5c0a0 if alternate else 0x2e6f388,
        current_snapshot=0x88c69e0 if alternate else 0x8894a78,
        original_range_API=0x28bbcc8,original_mask_marker=0x2e1b068,
        original_partial_update=0x2e3ee4c if alternate else 0x2e4b3b4,new_field_mask_injection=False,
        complete_native_validator_verified=False)


def alternate_capture_hook(emit,symbols):
    wrapper=emit(['stp x29,x30,[sp,#-0x20]!','mov x29,sp','str x0,[sp,#16]',
        f'bl {symbols["a7look_model_capture_alternate_setting"]}',
        'ldr x0,[sp,#16]','bl 0x2e068cc','ldp x29,x30,[sp],#0x20','ret'])
    return dict(site=0x2e3ee34,wrapper=wrapper,original=0x2e068cc,
        native_entry=0x2e3904c,original_snapshot=0x88c69e0,
        original_bytes=0x6114,before_original_unlock=True)
