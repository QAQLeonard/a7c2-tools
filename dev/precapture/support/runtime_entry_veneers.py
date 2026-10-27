"""Offline Thumb entry veneers for exact target runtime hook experiments.

High code is beyond the direct BL range of several original entries. These
gates preserve registers/flags and retain original paths before publication.
This is code generation only; executable storage/loading remain unqualified.
"""
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB
import struct
VENEER_BYTES=228
def veneer_bytes(count):
    if count not in (6,8,9):raise ValueError('Qualified six/eight/nine entry layout required')
    return count*16+(112 if count==9 else 96)+(36 if count==6 else 48)


def guarded_veneers(address, targets, ready, digest):
    """Six offline hooks: preserve registers/APSR and fall back until loaded.

    A matching publication is a prerequisite only, not physical ownership or
    an integrity check on every entry. The boot loader must validate the
    complete payload and mapping before publishing it.
    """
    names=('queue','replay','button','frame','reference','release')
    if len(targets)>=8:names+=('capture_lifetime','drop_lifetime')
    if len(targets)==9:names+=('saved_lifetime',)
    if address&3 or tuple(targets)!=names or not digest:
        raise ValueError('Exact six-hook target table required')
    ks=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    def asm(text,at):
        value,_=ks.asm(text,addr=at)
        if value is None:raise ValueError('Unencodable native entry veneer')
        return bytes(value)
    # Each8-byte entry saves the ORIGINAL LR before its BL sets an entry
    # index. The common body owns all scratch saves and literal pairs. This
    # leaves room for lifetime observers without extending resident storage.
    table=address+8*len(names)
    common=table+8*len(names)
    common_bytes=112 if len(names)==9 else 96
    fallback_base=common+common_bytes
    fallbacks={'queue':0x4b3e91,'replay':fallback_base|1,
        'button':(fallback_base+12)|1,'frame':0xb370fb,
        'reference':(fallback_base+24)|1,'release':0xbec02b}
    if len(names)>=8:fallbacks.update(capture_lifetime=0x479fc9,drop_lifetime=(fallback_base+36)|1)
    if len(names)==9:fallbacks['saved_lifetime']=0x485d29
    output=bytearray(veneer_bytes(len(names)))
    rows=[]
    for i,name in enumerate(names):
        target=targets[name]
        if not target&1:raise ValueError('Thumb hook destination required')
        at=address+i*8
        code=asm(';'.join(('sub sp,#4','push {lr}',f'bl {common:#x}')),at)
        if len(code)!=8:raise ValueError('Entry veneer differs from fixed slot')
        output[i*8:i*8+8]=code
        output[table-address+i*8:table-address+i*8+8]=struct.pack('<2I',target,fallbacks[name])
        rows.append(dict(symbol='precapture_hook_'+name,address=hex(at),
            target=hex(target),fallback=hex(fallbacks[name]),bytes=len(code)))
    decision=('cmp r2,r3','beq gate_pass',f'ldr r3,={digest^0xa71c4e29:#x}','cmp r2,r3','bne gate_fallback',
        f'ldr r2,={address+9:#x}','cmp lr,r2','beq gate_pass','gate_fallback: mov r0,r1','gate_pass:') if len(names)==9 else ('cmp r2,r3','it ne','movne r0,r1')
    code=asm(';'.join(('push {r0,r1,r2,r3,r12}','mrs r12,apsr','push {r12,lr}',
        f'ldr r1,={address+9:#x}','sub.w r0,lr,r1',f'ldr r1,={table:#x}',
        'add r1,r0','ldrd r0,r1,[r1]',f'ldr r2,={ready:#x}','ldr r2,[r2]',
        f'ldr r3,={digest:#x}',*decision,'str r0,[sp,#32]',
        'pop {r12,lr}','msr APSR_nzcvq,r12','pop {r0,r1,r2,r3,r12,lr}','pop {pc}')),common)
    if len(code)>common_bytes:raise ValueError('Shared entry gate exceeds fixed slot')
    output[common-address:common-address+len(code)]=code
    for i,(instruction,rejoin) in enumerate((('ldr.w r0,[r8]',0xb20127),
            ('ldrb.w r2,[r10,#0xf1]',0x4b5309),
            ('ldrb.w r0,[r0,#0xf1]',0x4b555f))):
        at=fallback_base+i*12
        code=asm(instruction+f';ldr.w pc,={rejoin:#x}',at)
        if len(code)!=12:raise ValueError('Native fallback extent differs')
        begin=fallback_base-address+i*12;output[begin:begin+12]=code
    if len(names)>=8:
        code=asm('push {r4,r5,r6,r7,lr};add r7,sp,#12;ldr.w pc,=0xc1ebdb',fallback_base+36)
        if len(code)!=12:raise ValueError('Displaced original drop prologue differs')
        begin=fallback_base-address+36;output[begin:begin+12]=code
    return bytes(output),rows
