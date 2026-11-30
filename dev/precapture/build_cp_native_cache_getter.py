"""Port the native pre-capture cache-ID exception in its existing function.

The original cache pointer, IDs, diagnostic strings/line/arguments and stack
ABI are preserved. Only the missing enable-byte condition is added.
"""
import argparse,json
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB

def build(cp,current,out):
    out.mkdir(exist_ok=False);raw=cp.read_bytes();base=0x108000;entry=0xb0e1a4
    prior=json.loads((current/'gateways.private.json').read_text())
    runtime=json.loads((current/'runtime-gateways.private.json').read_text())
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB);engine=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    original=list(decoder.disasm(raw[entry-base:entry-base+54],entry))
    assert original[0].op_str=='{r4, r6, r7, lr}' and original[-1].address==0xb0e1d8
    expected={0xb0e1aa:('movw','r4, #0xf4d8'),0xb0e1b4:('cmp','r3, r0'),
        0xb0e1b8:('movw','r1, #0xeb77'),0xb0e1be:('movw','r0, #0xeb95'),
        0xb0e1ce:('bl','#0xb4457a')}
    found={i.address:(i.mnemonic,i.op_str) for i in original}
    for at,value in expected.items():assert found[at]==value,(hex(at),found[at])
    text=';'.join(('push {r4,r6,r7,lr}','add r7,sp,#8','sub sp,#8',
        'ldr r4,cache_word','ldr r3,[r4]','cmp r3,r0','beq done',
        'ldrb.w r1,[r4,#0xd97]','cbnz r1,done','ldr r1,context_word',
        'str r0,[sp]','add.w r0,r1,#30','movw r2,#0x1a8','bl 0xb4457a',
        'done:add.w r0,r4,#8','add sp,#8','pop {r4,r6,r7,pc}',
        '.align 2','cache_word:.word 0x171f4d8','context_word:.word 0xfbeb77'))
    code=bytes(engine.asm(text,addr=entry)[0])
    if len(code)>54:raise ValueError('Original cache getter window exceeded: '+str(len(code)))
    # Resolve the native logger at its final instruction coordinate.
    call=next(i for i in decoder.disasm(code,entry) if i.mnemonic=='bl')
    offset=call.address-entry
    code=code[:offset]+bytes(engine.asm('bl 0xb4457a',addr=call.address)[0])+code[offset+4:]
    code+=b'\x00\xbf'*((54-len(code))//2)
    window=dict(name='native_parameter_cache_ID_exception',address=entry,offset=entry-base,bytes=54,
        before=raw[entry-base:entry-base+54].hex(),after=code.hex())
    windows=prior['windows']+[window];runtime['windows'].append(window)
    report=dict(prior,windows=windows,changed_bytes=sum(w['bytes'] for w in windows),
        native_cache_ID_exception=True,cache_IDs_not_overwritten=True,installed=False)
    (out/'gateways.private.json').write_text(json.dumps(report,indent=2))
    (out/'runtime-gateways.private.json').write_text(json.dumps(runtime,indent=2))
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
