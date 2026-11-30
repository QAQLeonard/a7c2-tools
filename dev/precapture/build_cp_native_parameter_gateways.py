"""Typed native dispatch upgrade; preserves all absent-module fallbacks.

Reuses the declared frame/reference function windows. Extra call windows
delegate to original C2 functions; no payload arena or image data is used.
"""
import argparse,json
from pathlib import Path
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB

def build(cp,current,out):
    out.mkdir(exist_ok=False);raw=cp.read_bytes();base=0x108000
    old=json.loads(current.read_text());known={w['name']:w for w in old['windows']}
    frame,reference=0xb370fa,0x4b554c
    for name in ('frame','reference'):
        w=known[name];actual=raw[w['address']-base:w['address']-base+w['bytes']]
        if actual not in (bytes.fromhex(w['before']),bytes.fromhex(w['after'])):
            raise ValueError('Unknown existing native gateway: '+name)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB);engine=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    prefix=list(decoder.disasm(raw[reference-base:reference-base+14],reference))
    assert [(i.mnemonic,i.op_str) for i in prefix]==[
        ('cmp.w','sb, #0xd'),('beq','#0x4b5576'),
        ('movw','r0, #0x33a4'),('movt','r0, #0x1a5')]
    # frame+6 is the typed parameter-call entry; frame+10 common lookup.
    fallback=reference+10;param_check=reference+22;parameter_branch=frame+38
    frame_text=';'.join((
        'push {r2,r3}','movs r2,#100','b common',
        'parameter_entry:push {r2,r3}','movs r2,#104',
        'common:ldr r3,root_word','ldr r3,[r3]','cbz r3,not_loaded',
        'ldr r3,[r3,#8]','cbz r3,not_loaded','ldr.w r12,[r3,r2]',
        'pop {r2,r3}','bx r12','not_loaded:b.w '+hex(fallback),
        '.align 2','root_word:.word 0x1209fdc',
        'parameter_branch:bmi type_fallback','b.w 0x8b5586',
        'type_fallback:b.w 0x351a48'))
    reference_text=';'.join((
        'push {r2,r3}','movs r2,#108','bl '+hex(frame+10),'b 0x4b5576',
        'fallback:cmp r2,#104','pop {r2,r3}','beq parameters',
        'bpl reference_return','movs r0,#0','reference_return:bx lr',
        'parameters:cmp r0,#1','bls scalar_parameter','b.w 0x4714ac',
        'scalar_parameter:push {r3}','mov r3,lr','lsls r3,r3,#16',
        'pop {r3}','b.w '+hex(parameter_branch)))
    f=bytes(engine.asm(frame_text,addr=frame)[0]);v=bytes(engine.asm(reference_text,addr=reference)[0])
    if len(f)!=48 or len(v)!=42:raise ValueError('Native typed windows do not fit exactly: '+str((len(f),len(v))))
    # Keystone's multi-statement alignment relaxation shifts these numeric
    # destinations by two. Encode external jumps at their final addresses.
    f=f[:40]+bytes(engine.asm('b.w 0x8b5586',addr=frame+40)[0])+bytes(engine.asm('b.w 0x351a48',addr=frame+44)[0])
    for code,at,targets in ((f,frame,{frame+28:reference+10,frame+40:0x8b5586,frame+44:0x351a48}),
            (v,reference,{reference+4:frame+10,reference+8:0x4b5576,reference+26:0x4714ac,reference+38:parameter_branch})):
        decoded={i.address:i for i in decoder.disasm(code,at)}
        for site,target in targets.items():
            if decoded[site].op_str!='#'+hex(target):raise ValueError('Encoded native target differs at '+hex(site))
    # Branch routing uses the proven 0/1 first argument of the two C2
    # processing callers and8b803e's8cabd4 predicate. Header destination
    # pointers are native object addresses, not scalar arguments.
    calls=((0x8b5544,0x8b5586),(0x8b5fc6,0x8b5586),
        (0xb0c468,0x4714ac),(0x8b803e,0x351a48))
    windows=[]
    def add(name,at,data):
        windows.append(dict(name=name,address=at,offset=at-base,bytes=len(data),
            before=raw[at-base:at-base+len(data)].hex(),after=data.hex()))
    add('frame_parameter_dispatch',frame,f);add('reference_parameter_dispatch',reference,v)
    for at,target in calls:
        i=next(decoder.disasm(raw[at-base:at-base+4],at))
        if (i.mnemonic,i.op_str)!=('bl','#'+hex(target)):raise ValueError('Native caller changed: '+hex(at))
        add('native_parameter_call_'+hex(at),at,bytes(engine.asm('bl '+hex(frame+6),addr=at)[0]))
    runtime=[w for w in old['windows'] if w['name'] not in ('frame','reference')]+windows
    report=dict(camera_IO=False,windows=windows,changed_bytes=sum(w['bytes'] for w in windows),
        parameter_entry=frame+6,frame_entry=frame,controller_callback_prefix=96,
        callback_offsets=[100,104,108],generation_gate_removed=True,
        no_extra_runtime_region=True,no_8KiB_use=True,
        native_fallbacks=dict(parameter_helper=0x8b5586,header_copy=0x4714ac,type_helper=0x351a48),
        installed=False)
    (out/'gateways.private.json').write_text(json.dumps(report,indent=2))
    (out/'runtime-gateways.private.json').write_text(json.dumps(dict(old,camera_IO=False,windows=runtime),indent=2))
    candidate=bytearray(raw)
    for w in windows:candidate[w['offset']:w['offset']+w['bytes']]=bytes.fromhex(w['after'])
    (out/'cp-candidate.private.bin').write_bytes(candidate)
    inverse=bytearray(candidate)
    for w in windows:inverse[w['offset']:w['offset']+w['bytes']]=bytes.fromhex(w['before'])
    assert bytes(inverse)==raw
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(build(a.cp,a.current,a.output),indent=2))
