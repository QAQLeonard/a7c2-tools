"""Seventh-slot namespace, after its native indexed consumers are linked."""
from ap_extra_look_ui import labels


def activation_hooks(emit,slots=7):
    if slots!=7:
        from ap_extra_look_layout import LookLayout
        config=LookLayout(slots)
        decoder=emit(lambda address:labels(address,[
            'stp x16,x17,[sp,#-0x10]!',*config.normalize('w0',first=19),
            'sub w0,w0,#1','cmp w0,w0','ldp x16,x17,[sp],#0x10','ret',
            'old:','ldp x16,x17,[sp],#0x10','cmp w0,#18','b 0x2d508c4']))
        converter=emit(lambda address:labels(address,[
            'stp x16,x17,[sp,#-0x10]!',*config.normalize('w0',first=19),
            'mov w16,#248','sub w0,w16,w17','strb w0,[x2]',
            'ldp x16,x17,[sp],#0x10','ret',
            'old:','ldp x16,x17,[sp],#0x10','cmp w0,#16','b 0x35287f4']))
        return dict(raw_values=list(range(19,19+config.extras)),model_indices=list(range(18,config.models)),
            CP_selectors=list(range(248,254-slots,-1)),original_CP_selectors=list(range(249,255)),
            sentinel255_preserved=True,original_converter_executable_bytes=76,
            adjacent_name_hook=0x352883c,rows=[
                dict(site=0x2d508c0,original='cmp w0,#18',wrapper=decoder),
                dict(site=0x35287f0,original='cmp w0,#16',wrapper=converter)],
            original12_template_inverse_retained=True)
    decoder=emit(lambda address:labels(address,[
        'cmp w0,#19','b.ne @old','mov w0,#18','ret',
        'old:','cmp w0,#18','b 0x2d508c4']))
    converter=emit(lambda address:labels(address,[
        'cmp w0,#19','b.ne @old','mov w0,#248','strb w0,[x2]','ret',
        'old:','cmp w0,#16','b 0x35287f4']))
    return dict(raw=19,model_index=18,CP_selector=248,
        original_CP_selectors=[249,250,251,252,253,254],
        sentinel255_preserved=True,unassigned237_through247_preserved=True,
        original_converter_executable_bytes=76,adjacent_name_hook=0x352883c,
        rows=[dict(site=0x2d508c0,original='cmp w0,#18',wrapper=decoder),
              dict(site=0x35287f0,original='cmp w0,#16',wrapper=converter)],
        original12_template_inverse_retained=True)
