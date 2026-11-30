"""Extend the typed bridge with the existing native reconfiguration callback.

No new arena: the original12-byte callback wrapper and70-byte configure
function retain a source-equivalent fallback, including its busy assertion.
The core publishes its root only after all controller callbacks are admitted.
"""
import argparse,json,struct
from pathlib import Path
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB

def build(cp,parameters,out):
    out.mkdir(exist_ok=False);raw=cp.read_bytes();base=0x108000
    p=json.loads((parameters/'gateways.private.json').read_text())
    runtime=json.loads((parameters/'runtime-gateways.private.json').read_text())
    engine=Ks(KS_ARCH_ARM,KS_MODE_THUMB);decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    wrapper,configure=0xb11b28,0xb11d32
    before=list(decoder.disasm(raw[wrapper-base:wrapper-base+12],wrapper))
    assert [(i.mnemonic,i.op_str) for i in before]==[
        ('movw','r0, #0x5c70'),('movt','r0, #0x1a4'),('b.w','#0xb11d32')]
    original=list(decoder.disasm(raw[configure-base:configure-base+70],configure))
    assert original[0].op_str=='r1, [r0, #0x1c]' and original[-1].mnemonic=='bx'
    text=';'.join((
        'ldr r0,queue_word','ldr r1,[r0,#28]','cbz r1,configure_empty',
        'ldr r0,filename_word','ldr r1,context_word','movs r2,#44','b.w 0xb4457a',
        'configure_empty:ldr r1,debug_word','ldrb r2,[r1]','ldrb r1,[r1,#1]',
        'cmp r2,#1','ite eq','moveq r2,#0','movne r2,#1','str r2,[r0,#20]',
        'cbnz r2,store_limit','movs r2,#10','muls r1,r2','store_limit:str r1,[r0,#24]','bx lr',
        '.align 2','queue_word:.word 0x1a45c70','filename_word:.word 0xf5ce1c',
        'context_word:.word 0xfbf320','debug_word:.word 0x1a53496',
        'callback_stub:ldr.w r12,[r3,#112]','bx r12','.align 2','root_word:.word 0x1209fdc'))
    code=bytes(engine.asm(text,addr=configure)[0])
    if len(code)!=70:raise ValueError('Declared configuration window differs: '+str(len(code)))
    # Resolve external branch at final instruction coordinates, independent
    # of assembler alignment relaxation. Native assertion arguments remain.
    instructions=list(decoder.disasm(code[:42],configure))
    branch=next(i for i in instructions if i.mnemonic=='b.w')
    at=branch.address-configure
    code=code[:at]+bytes(engine.asm('b.w 0xb4457a',addr=branch.address)[0])+code[at+4:]
    assert struct.unpack_from('<4I',code,42)==(0x1a45c70,0xf5ce1c,0xfbf320,0x1a53496)
    stub,root=configure+58,configure+66
    wrapper_code=bytes(engine.asm(';'.join((
        'ldr r3,[pc,#'+str(root-((wrapper+4)&~3))+']','ldr r3,[r3]',
        'cbz r3,absent','ldr r3,[r3,#8]','b '+hex(stub),'absent:b '+hex(configure))),addr=wrapper)[0])
    if len(wrapper_code)!=12:raise ValueError('Declared callback window differs')
    decoded={i.address:i for i in decoder.disasm(wrapper_code,wrapper)}
    assert decoded[wrapper+8].op_str=='#'+hex(stub) and decoded[wrapper+10].op_str=='#'+hex(configure)
    windows=list(p['windows'])
    for name,at,payload in (('native_queue_reconfigure_callback',wrapper,wrapper_code),('native_queue_configuration_fallback',configure,code)):
        windows.append(dict(name=name,address=at,offset=at-base,bytes=len(payload),
            before=raw[at-base:at-base+len(payload)].hex(),after=payload.hex()))
    report=dict(p,windows=windows,changed_bytes=sum(w['bytes'] for w in windows),
        callback_offsets=[100,104,108,112],callback_ABI=0x32504350,
        root_published_only_after_controller_bind=True,native_debug_source_writes=False,
        original_busy_assertion_preserved=True,installed=False)
    runtime['windows']+=windows[-2:]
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
    for n in ('cp','parameters','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(build(a.cp,a.parameters,a.output),indent=2))
