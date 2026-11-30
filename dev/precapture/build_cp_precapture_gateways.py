"""Two explicit default-OFF native control gateways; offline window output only."""
import argparse,json,struct
from pathlib import Path
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB

def build(cp,out):
    out.mkdir(exist_ok=False);raw=cp.read_bytes();base=0x108000
    frame,reference=0xb370fa,0x4b555a
    # The mode-setting caller carries an integer in r4; only the parameter
    # producer carries a context pointer. Qualify both before distinguishing.
    w=memoryview(raw).cast('H');callers=[]
    for k in range(len(w)-1):
        a,b=w[k:k+2]
        if a&0xf800!=0xf000 or b&0xd000 not in (0x9000,0xd000):continue
        sign=(a>>10)&1;i1=1^((b>>13)&1)^sign;i2=1^((b>>11)&1)^sign
        delta=(sign<<24)|(i1<<23)|(i2<<22)|((a&1023)<<12)|((b&2047)<<1)
        if sign:delta-=1<<25
        if base+2*k+4+delta==frame:callers.append(base+2*k)
    if callers!=[0x476aaa,base+0xa0612a]:raise ValueError('Frame predicate caller contract changed: '+repr(callers))
    assert ((callers[0]+5)>>23)==0 and ((callers[1]+5)>>23)==1
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    original=list(decoder.disasm(raw[frame-base:frame-base+48],frame))
    assert original[0].mnemonic=='movw' and original[-1].mnemonic=='bx' and original[-1].address==frame+46
    native_reference=list(decoder.disasm(raw[reference-base:reference-base+28],reference))
    assert native_reference[0].op_str=='r0, [r0, #0xf1]'
    assert any(i.mnemonic=='bl' and i.op_str=='#0xb22392' for i in native_reference)
    assert any(i.mnemonic=='bl' and i.op_str=='#0xb223ee' for i in native_reference)
    asm=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    frame_code=';'.join(('mov r1,lr','lsrs r1,r1,#23','beq off',
        'ldrb.w r1,[r4,#0xd9c]','cmp r1,#13','bne off',
        'ldr r1,root_word','ldr r1,[r1]','cbz r1,off','ldr r1,[r1,#8]','cbz r1,off',
        'ldr r0,[r4,#16]','cbnz r0,off','ldr r0,[r1,#52]','cmp r0,#0','it ne',
        'movne r0,#1','bx lr','off:movs r0,#0','bx lr','.align 2','root_word:.word 0x1209fdc'))
    reference_code=';'.join(('push.w {r0,r1,r2,r3,r12,lr}','ldr r3,root_word','ldr r3,[r3]',
        'cbz r3,done','ldr r3,[r3,#12]','cbz r3,done','blx r3',
        'done:pop.w {r0,r1,r2,r3,r12,lr}','b 0x4b5576','.align 2','root_word:.word 0x1209fdc'))
    windows=[]
    for name,address,capacity,source in (('frame',frame,48,frame_code),('reference',reference,28,reference_code)):
        code=bytes(asm.asm(source,addr=address)[0])
        if len(code)>capacity:raise ValueError('Explicit native gateway window exceeded')
        padded=code+b'\x00\xbf'*((capacity-len(code))//2)
        before=raw[address-base:address-base+capacity]
        (out/(name+'.before.bin')).write_bytes(before);(out/(name+'.gateway.bin')).write_bytes(padded)
        windows.append(dict(name=name,address=address,offset=address-base,bytes=capacity,
            code_bytes=len(code),before=before.hex(),after=padded.hex()))
    report=dict(camera_IO=False,windows=windows,frame_callers=callers,platform_root=0x1209fdc,
        no_extra_code_region=True,no_legacy_8KiB_use=True,default_without_modules='pre-capture OFF',
        factory_debug_precapture_gate_replaced=True,arbitration_and_release_hooks_not_in_this_package=True,
        complete_precapture=False,installed=False)
    (out/'gateways.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();print(json.dumps(build(args.cp,args.output),indent=2))
