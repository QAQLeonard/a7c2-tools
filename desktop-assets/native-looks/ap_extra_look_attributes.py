"""Preserve the native undefined-attribute contract in the enlarged model."""
from ap_extra_look_ui import labels


def attribute_flag_guards(emit,undefined):
    rows=[]
    for site,invalid,valid,condition,original in [
        (0x28bb150,0x28bb16c,0x28bb154,'ls','b.hi 0x28bb16c'),
        (0x28bb1a4,0x28bb274,0x28bb1a8,'ls','b.hi 0x28bb274'),
        (0x28bb420,0x28bb43c,0x28bb424,'ls','b.hi 0x28bb43c'),
        (0x28bb46c,0x28bb48c,0x28bb470,'ls','b.hi 0x28bb48c'),
        (0x28bb634,0x28bb64c,0x28bb638,'ls','b.hi 0x28bb64c'),
        (0x28bbce0,0x28bbce4,0x28bbcfc,'le','b.le 0x28bbcfc')]:
        wrapper=emit(lambda address:labels(address,[
            f'b.{condition} @in_range','invalid:',f'b {invalid}','in_range:',
            # The signed LE form admits -1. No negative attribute is valid.
            'tbnz w0,#31,@invalid',
            'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
            f'mov w17,#{undefined}','cmp w0,w17','b.ne @valid',
            'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',
            f'b {invalid}','valid:',
            'ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',
            f'b {valid}']))
        rows.append(dict(site=site,invalid=invalid,wrapper=wrapper,
                         original=original,undefined=undefined))
    return rows


def attribute_range_selector(emit,ptr,layout):
    # The old 24-byte rows contain native validators and read-only enum/range
    # definitions. Keep every original row in place; select eleven appended
    # rows only for the new, non-undefined attributes.
    site=0x28bbd1c;first=layout['attributes'][0];count=len(layout['attributes'])
    wrapper=emit(lambda address:labels(address,[
        'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
        'cmp w19,#0x66b','b.eq @current_look',
        f'mov w17,#{first}','sub w17,w19,w17','cbz w17,@index',
        'sub w17,w17,#1','index:',f'cmp w17,#{count}','b.hs @old',
        *ptr('x4',layout['range_fields']),'mov w16,#24',
        'umaddl x4,w17,w16,x4','ldr x3,[x4]','b @done',
        'current_look:',*ptr('x4',layout['current_look_range']),
        'ldr x3,[x4]','b @done',
        'old:','add x4,x1,x0','ldr x3,[x1,x0]',
        'done:','ldr x16,[sp,#16]','msr nzcv,x16','ldp x16,x17,[sp],#0x20',
        'b 0x28bbd24']))
    return dict(site=site,wrapper=wrapper,original=['add x4,x1,x0','ldr x3,[x1,x0]'],
                extra_rows=count,range_fields=layout['range_fields'],
                current_look_attribute=0x66b,current_look_options=19+count//11,
                current_look_range=layout['current_look_range'],
                original_current_look_descriptor_retained=True)
