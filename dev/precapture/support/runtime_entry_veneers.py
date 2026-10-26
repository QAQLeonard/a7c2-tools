"""Offline Thumb entry veneers for exact target runtime hook experiments.

High code is beyond the direct BL range of several original entries. These
gates preserve registers/flags and retain original paths before publication.
This is code generation only; executable storage/loading remain unqualified.
"""
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB


def guarded_veneers(address, targets, ready, digest):
    """Six offline hooks: preserve registers/APSR and fall back until loaded.

    A matching publication is a prerequisite only, not physical ownership or
    an integrity check on every entry. The boot loader must validate the
    complete payload and mapping before publishing it.
    """
    names=('queue','replay','button','frame','reference','release')
    if address&3 or tuple(targets)!=names or not digest:
        raise ValueError('Exact six-hook target table required')
    ks=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    def asm(text,at):
        value,_=ks.asm(text,addr=at)
        if value is None:raise ValueError('Unencodable native entry veneer')
        return bytes(value)
    common=address+192
    fallback_base=address+256
    fallbacks={'queue':0x4b3e91,'replay':fallback_base|1,
        'button':(fallback_base+12)|1,'frame':0xb370fb,
        'reference':(fallback_base+24)|1,'release':0xbec02b}
    output=bytearray(292)
    rows=[]
    for i,name in enumerate(names):
        target=targets[name]
        if not target&1:raise ValueError('Thumb hook destination required')
        at=address+i*32
        code=asm(';'.join(('sub sp,#4','push {r0,r1,r12,lr}',
            f'ldr r0,={target:#x}',f'ldr r1,={fallbacks[name]:#x}',
            f'b.w {common:#x}')),at)
        if len(code)>32:raise ValueError('Entry veneer exceeds fixed slot')
        output[i*32:i*32+len(code)]=code
        rows.append(dict(symbol='precapture_hook_'+name,address=hex(at),
            target=hex(target),fallback=hex(fallbacks[name]),bytes=len(code)))
    code=asm(';'.join(('mrs r12,apsr','push {r12,lr}',
        f'ldr r12,={ready:#x}','ldr r12,[r12]',f'ldr lr,={digest:#x}',
        'cmp r12,lr','it ne','movne r0,r1','str r0,[sp,#24]',
        'pop {r12,lr}','msr APSR_nzcvq,r12','pop {r0,r1,r12,lr}','pop {pc}')),common)
    if len(code)>64:raise ValueError('Shared entry gate exceeds fixed slot')
    output[192:192+len(code)]=code
    for i,(instruction,rejoin) in enumerate((('ldr.w r0,[r8]',0xb20127),
            ('ldrb.w r2,[r10,#0xf1]',0x4b5309),
            ('ldrb.w r0,[r0,#0xf1]',0x4b555f))):
        at=fallback_base+i*12
        code=asm(instruction+f';ldr.w pc,={rejoin:#x}',at)
        if len(code)!=12:raise ValueError('Native fallback extent differs')
        output[256+i*12:268+i*12]=code
    return bytes(output),rows
