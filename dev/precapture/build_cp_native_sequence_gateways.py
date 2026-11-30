"""Compose the owned platform ingress and three direct native V4 calls.

Offline artifacts only. Preserve prior windows and exact inverse bytes;
no device transaction, unknown-hole placement or runtime hash is supplied.
"""
import argparse,json
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB

def build(cp,current,platform,out):
    out.mkdir(exist_ok=False);raw=cp.read_bytes();base=0x108000
    prior=json.loads((current/'gateways.private.json').read_text())
    runtime=json.loads((current/'runtime-gateways.private.json').read_text())
    pm=json.loads((platform/'bootstrap.private.json').read_text())
    if not pm['native_dispatch'] or pm['model_ports'] or pm['entry']!=0x10c6b85:
        raise ValueError('Need the native-address owned platform dispatch')
    code=(platform/'bootstrap.code.bin').read_bytes()
    if len(code)>1148:raise ValueError('Owned ingress capacity exceeded')
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB);k=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    added=[]
    def add(name,at,payload):
        added.append(dict(name=name,address=at,offset=at-base,bytes=len(payload),
            before=raw[at-base:at-base+len(payload)].hex(),after=payload.hex()))
    add('native_owned_module_dispatch_platform',0x10c6b84,code+bytes(1148-len(code)))
    for name,at,mnemonic,operands in (
        ('native_timeshift_constructor',0xb0c506,'ldr.w','r0, [r4, #0x208]'),
        ('native_timeshift_auxiliary_store',0xb19c02,'str.w','r0, [r4, #0x9c0]'),
        ('native_timeshift_selector',0x4833d0,'ldr.w','r4, [r1, r0, lsl #2]')):
        i=next(d.disasm(raw[at-base:at-base+4],at))
        if (i.mnemonic,i.op_str)!=(mnemonic,operands):raise ValueError('Native call source differs: '+hex(at))
        add(name,at,bytes(k.asm('bl '+hex(pm['native_dispatch_entry']&~1),addr=at)[0]))
    selector_context=list(d.disasm(raw[0x4833ce-base:0x4833d6-base],0x4833ce))
    assert [(i.mnemonic,i.op_str) for i in selector_context]==[
        ('cmp','r0, #0'),('ldr.w','r4, [r1, r0, lsl #2]'),('bne','#0x483448')]
    # Pin the actual20-byte descriptor indexing, not the old draft's12.
    index=next(d.disasm(raw[0x48346a-base:0x48346e-base],0x48346a))
    assert (index.mnemonic,index.op_str)==('add.w','r0, r4, r4, lsl #2')
    windows=prior['windows']+added
    result=dict(prior,windows=windows,callback_ABI=0x34504350,
        changed_bytes=sum(w['bytes'] for w in windows),native_timeshift_sequence=True,
        native_dispatch_entry=pm['native_dispatch_entry'],platform_bytes=len(code),
        native_descriptor_stride=20,no_unknown_arena=True,installed=False,complete_precapture=False)
    runtime.update(callback_ABI=0x34504350,native_timeshift_sequence=True)
    runtime['windows']+=added
    candidate=bytearray(raw)
    for w in windows:
        before=bytes.fromhex(w['before']);after=bytes.fromhex(w['after'])
        actual=raw[w['offset']:w['offset']+w['bytes']]
        if actual not in (before,after):raise ValueError('Unknown inherited window: '+w['name'])
        candidate[w['offset']:w['offset']+w['bytes']]=after
    (out/'cp-candidate.private.bin').write_bytes(candidate)
    # Original prior windows may already be applied to the supplied baseline.
    for w in added:candidate[w['offset']:w['offset']+w['bytes']]=bytes.fromhex(w['before'])
    assert bytes(candidate)==raw
    (out/'gateways.private.json').write_text(json.dumps(result,indent=2))
    (out/'runtime-gateways.private.json').write_text(json.dumps(runtime,indent=2))
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','current','platform','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=build(a.cp,a.current,a.platform,a.output)
    print(len(r['windows']),'upgrade windows;',r['changed_bytes'],'bytes; native owned ingress',r['platform_bytes'])
