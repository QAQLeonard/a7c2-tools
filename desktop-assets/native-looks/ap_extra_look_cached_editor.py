"""Reads of scr7036_0030's parameter cache, captured by its existing owner."""
from ap_extra_look_ui import labels
from ap_extra_look_layout import LookLayout


def cached_editor_hooks(emit,scene,slots=7):
    counts=LookLayout(slots)
    owner=next(o for o in scene['owners']if o['name']=='scr7036_0030')
    record=owner['instances'][0]['record']
    rows=[]

    def hook(site,original,kind,family=None):
        if kind=='flag':
            selected=[f'add x17,x20,#{record>>12},lsl #12',
                      f'ldrb w0,[x17,#{(record&4095)+48+40*family+20}]']
        elif kind=='value':
            selected=[f'add x17,x20,#{record>>12},lsl #12',
                      f'ldr w0,[x17,#{(record&4095)+family*4}]']
        elif kind=='shared_value':
            selected=[]
            for f,offset in [(3,0x9fc),(5,0xaf8),(7,0xbf4),(9,0xcf0)]:
                selected += [f'cmp x1,#{offset+18}',f'b.ne @next{f}',
                             f'add x17,x20,#{record>>12},lsl #12',
                             f'ldr w0,[x17,#{(record&4095)+f*4}]','b @done',f'next{f}:']
            selected+=['b @old']
        elif kind=='base':selected=['mov w21,#0']
        elif kind=='default':selected=[f'ldr w0,[x20,#{0x2848+(family-3)*0x1f8}]']
        else:raise ValueError(kind)
        if slots>7:
            def captured(f,flag=False):
                offset=(record&4095)+(counts.descriptor_offset+40*f+20 if flag else f*4)
                return [f'mov x16,#{440 if flag else 44}','mul x17,x17,x16',
                    'add x17,x20,x17',f'add x17,x17,#{record>>12},lsl #12',
                    f'{"ldrb" if flag else "ldr"} w0,[x17,#{offset}]']
            if kind in ('flag','value'):selected=captured(family,kind=='flag')
            elif kind=='shared_value':
                selected=['sub x16,x1,x19']
                for f,offset in [(3,0x9fc),(5,0xaf8),(7,0xbf4),(9,0xcf0)]:
                    selected += [f'cmp x16,#{offset}',f'b.ne @next{f}',
                        *captured(f),'b @done',f'next{f}:']
                selected+=['b @old']
            wrapper=emit(lambda address:labels(address,[
                'stp x16,x17,[sp,#-0x20]!','mrs x16,nzcv','str x16,[sp,#16]',
                *counts.normalize('w19'),*selected,'b @done','old:',original,
                'done:','ldr x16,[sp,#16]','msr nzcv,x16',
                'ldp x16,x17,[sp],#0x20',f'b {site+4}']))
        else:
            wrapper=emit(lambda address:labels(address,[
                'stp x16,x17,[sp,#-0x10]!','mrs x16,nzcv',
                'cmp w19,#18','b.ne @old',*selected,'b @done',
                'old:',original,'done:','msr nzcv,x16',
                'ldp x16,x17,[sp],#0x10',f'b {site+4}']))
        rows.append(dict(site=site,original=original,wrapper=wrapper,kind=kind,
                         family=family,record=record,owner=owner['name']))

    for family,site,offset in [(3,0x21b0edc,0x84c),(4,0x21b0ef8,0xa44),
            (5,0x21b0f04,0xc3c),(6,0x21b0f10,0xe34),
            (7,0x21b0f1c,0x2c),(8,0x21b0f28,0x224),
            (9,0x21b0f34,0x41c),(10,0x21b0f40,0x614)]:
        hook(site,f'ldrb w0,[x1,#{offset}]','flag',family)
    for family,site,offset in [(0,0x21b10d0,0x3968),(4,0x21b10f8,0x29e8),
            (6,0x21b110c,0x2dd8),(8,0x21b1120,0x31c8),(10,0x21b1134,0x35b8)]:
        hook(site,f'ldr w0,[x1,#{offset}]','value',family)
    hook(0x21b10ec,'ldr w0,[x20,x1,lsl #2]','shared_value')
    hook(0x21b12a0,'ldr w21,[x1,#0x3968]','base',0)
    for f in range(3,11):
        site=0x21b1380 if f==3 else 0x21b1398+(f-4)*8
        hook(site,f'ldr w0,[x1,#{0x2848+(f-3)*0x1f8}]','default',f)
    return rows
