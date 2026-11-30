"""Source-bound early/late native mode-completion upgrade, no extra arena.

Absent-module behavior is compared with the installed control baseline:
its existing frame gateway returns OFF without a module, so its legacy
debug-wait block is skipped. The native ordinary1007 block remains intact.
"""
import argparse,json
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB

def build(cp,current,out):
    out.mkdir(exist_ok=False);raw=cp.read_bytes();base=0x108000
    prior=json.loads((current/'gateways.private.json').read_text());runtime=json.loads((current/'runtime-gateways.private.json').read_text())
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB);asm=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    at=0x476aa8;early=0x476a48
    i=next(decoder.disasm(raw[early-base:early-base+4],early));assert (i.mnemonic,i.op_str)==('ldr.w','sl, [r5, #8]')
    original={i.address:(i.mnemonic,i.op_str) for i in decoder.disasm(raw[at-base:at-base+34],at)}
    assert original[at]==('mov','r0, r4') and original[at+2]==('bl','#0xb370fa')
    previous=next(decoder.disasm(raw[at-base-4:at-base],at-4));assert (previous.mnemonic,previous.op_str)==('bl','#0x870d52')
    # The late entry is a native fallthrough. Its link discriminator is
    # valid only because this exact preceding callee preserves LR.
    leaf=list(decoder.disasm(raw[0x870d52-base:0x870d5e-base],0x870d52))
    assert [(i.mnemonic,i.op_str) for i in leaf]==[
        ('movw','r1, #0x402d'),('movt','r1, #0x1ad'),('strb','r0, [r1]'),('bx','lr')]
    code=bytes(asm.asm(';'.join(('ldr r3,root_word','ldr r3,[r3]','cbz r3,absent',
        'ldr r3,[r3,#8]','cbz r3,absent','ldr.w r12,[r3,#104]','bx r12',
        'absent:tst.w lr,#0x20','bne 0x476aca','ldr.w sl,[r5,#8]','bx lr',
        '.align 2','root_word:.word 0x1209fdc')),addr=at)[0])
    if len(code)>34:raise ValueError('Original mode-completion window exceeded')
    branch=next(i for i in decoder.disasm(code,at) if i.mnemonic.startswith('bne'))
    j=branch.address-at;replacement=bytes(asm.asm('bne 0x476aca',addr=branch.address)[0]);assert len(replacement)==branch.size
    code=code[:j]+replacement+code[j+branch.size:];code+=b'\x00\xbf'*((34-len(code))//2)
    windows=list(prior['windows'])
    for name,address,payload in (
        ('native_mode_end_early_snapshot',early,bytes(asm.asm('bl '+hex(at),addr=early)[0])),
        ('native_mode_end_late_dispatch',at,code)):
        windows.append(dict(name=name,address=address,offset=address-base,bytes=len(payload),
            before=raw[address-base:address-base+len(payload)].hex(),after=payload.hex()))
    report=dict(prior,windows=windows,changed_bytes=sum(w['bytes'] for w in windows),callback_ABI=0x33504350,
        native_mode_end_early_late=True,ordinary_1007_is_count_notification_not_card_receipt=True,installed=False)
    report['late_dispatch_link_qualified_by_original_LR_preserving_leaf']=True
    runtime['windows']+=windows[-2:]
    (out/'gateways.private.json').write_text(json.dumps(report,indent=2));(out/'runtime-gateways.private.json').write_text(json.dumps(runtime,indent=2))
    candidate=bytearray(raw)
    for w in windows:
        assert raw[w['offset']:w['offset']+w['bytes']]==bytes.fromhex(w['before'])
        candidate[w['offset']:w['offset']+w['bytes']]=bytes.fromhex(w['after'])
    (out/'cp-candidate.private.bin').write_bytes(candidate)
    for w in windows:candidate[w['offset']:w['offset']+w['bytes']]=bytes.fromhex(w['before'])
    assert bytes(candidate)==raw
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','current','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(build(a.cp,a.current,a.output),indent=2))
