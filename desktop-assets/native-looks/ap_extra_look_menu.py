"""Native menu registration and shooting-icon mode dispatch for look slots."""
import struct


def checked_menu_property(read, extras):
    """Validate the reverse map the runtime borrows from custom slot one."""
    data = read(0x3dd2960, 5424 * 8)
    if len(data) != 5424 * 8:
        raise ValueError('Incomplete Creative Look reverse map')
    owners = set()
    for item, owner in struct.iter_unpack('<II', data):
        if item == 0x7f8:
            owners.add(owner)
        if 0x1532 <= item < 0x1532 + extras:
            raise ValueError('Extended Creative Look menu ID is already in use')
    if len(owners) != 1 or 0 in owners:
        raise ValueError('Missing or conflicting Creative Look menu property')
    return owners.pop()


def status_gate_instructions(extras):
    # Preserve the native B.NE, including its input flags and both exits.
    # When Creative Look is hidden (e.g. PP), do not query a stale property.
    # The visible path already selects both fixed and extended slot artwork.
    if not 1<=extras<=12:raise ValueError('Unexpected extended slot count')
    return ['b.ne @hidden','b 0x23e319c','hidden:','b 0x23e32fc']


def menu_hooks(emit,symbols,layout,slots=7):
    from ap_extra_look_layout import LookLayout
    config=LookLayout(slots)
    entries=[]
    for kind,site,original,got in [
        (0,0x167919c,0x1c22738,0x5b4d4b8),
        (1,0x16792a8,0x1c23088,0x5b9dcd0),
        (2,0x167dbd8,0x1c2414c,0x5b79a30),
        (3,0x167dc18,0x1c24340,0x5b66490)]:
        wrapper=emit(['stp x29,x30,[sp,#-0x30]!','mov x29,sp',
            'str x0,[sp,#16]',f'bl {original}','str x0,[sp,#24]',
            'ldr x0,[sp,#16]',f'mov w1,#{kind}',
            f'bl {symbols["a7look_model_register_menu"]}',
            'ldr x0,[sp,#24]','ldp x29,x30,[sp],#0x30','ret'])
        entries.append(dict(site=site,wrapper=wrapper,original=original,kind=kind,GOT=got))
    from ap_extra_look_ui import labels
    if slots!=7:
        title=emit(lambda address:labels(address,[
            'mov w2,#0x1532','sub w2,w1,w2',f'cmp w2,#{config.extras-1}','b.hi @original',
            'mov w0,#0xab32','add w0,w0,w2','movk w0,#0x200,lsl #16',
            'ldp x29,x30,[sp],#0x10','ret','original:','b 0x3528840']))
        status=emit(lambda address:labels(address,[
            'mov x21,x30','mov w0,#0x1d8','bl 0x1b6bb2c',
            'mov w2,#0x1532','sub w2,w0,w2',f'cmp w2,#{config.extras-1}','b.hi @original',
            'add w1,w2,w2,lsl #1','mov w0,#0x1ea6','add w1,w0,w1',
            'mov w0,#0x3ec8','add w0,w0,w2',
            'ldr w2,[x19,#0x50]','cmp w2,#0x5e4','csel w0,w1,w0,eq',
            'movk w0,#0x200,lsl #16','ret x21','original:','b 0x23e321c']))
        return dict(entries=entries,menu_values=list(range(0x1532,0x1532+config.extras)),
            raw_values=list(range(19,19+config.extras)),original_menu_items=19,menu_items=config.menu_items,
            original_model_items=18,model_items=config.models,custom_slots=slots,
            items_address=layout['menu_items'],info_count_site=0x5a2fde0+0x54,
            info_pointer_site=0x5a2fde0+0x58,original_items_address=0x5998e48,
            original_item_addresses_retained_in_lookup=True,original_failure_value=0x1531,
            global_raw19_normalizer=False,seventh_label_hook=dict(site=0x352883c,wrapper=title,original='nop'),
            seventh_status_icon_hook=dict(site=0x23e3210,wrapper=status,original='mov x21,x30'),
            label_ids=list(range(0x0200ab32,0x0200ab32+config.extras)),
            option_flag_callbacks=layout['current_look_callbacks'],CP_integration=False)
    title=emit(lambda address:labels(address,[
        'mov w2,#0x1532','cmp w1,w2','b.ne @original',
        'mov w0,#0xab32','movk w0,#0x200,lsl #16',
        'ldp x29,x30,[sp],#0x10','ret',
        'original:','b 0x3528840']))
    status=emit(lambda address:labels(address,[
        'mov x21,x30','mov w0,#0x1d8','bl 0x1b6bb2c',
        'mov w2,#0x1532','cmp w0,w2','b.ne @original',
        'ldr w2,[x19,#0x50]','cmp w2,#0x5e4',
        'mov w0,#0x3ec8','mov w1,#0x1ea6','csel w0,w1,w0,eq',
        'movk w0,#0x200,lsl #16','ret x21',
        'original:','b 0x23e321c']))
    return dict(entries=entries,menu_value=0x1532,raw_value=19,
        original_menu_items=19,menu_items=20,original_model_items=18,
        model_items=19,custom_slots=7,items_address=layout['menu_items'],
        info_count_site=0x5a2fde0+0x54,info_pointer_site=0x5a2fde0+0x58,
        original_items_address=0x5998e48,original_item_addresses_retained_in_lookup=True,
        original_failure_value=0x1531,global_raw19_normalizer=False,
        seventh_option_flag_callback=layout['current_look_callback'],
        seventh_label_id=0x0200ab32,
        seventh_label_hook=dict(site=0x352883c,wrapper=title,original='nop'),
        seventh_normal_icon=0x02001ea4,seventh_selected_icon=0x02001ea5,
        seventh_compact_selected_icon=0x02001ea6,seventh_compact_normal_icon=0x02003ec8,
        seventh_status_icon_hook=dict(site=0x23e3210,wrapper=status,original='mov x21,x30'),
        seventh_label_resources='AB32 appended to all68 native name resources; resource composition required',
        CP_integration=False)
