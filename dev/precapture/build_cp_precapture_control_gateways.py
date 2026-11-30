"""Native CAP-loop and arbitration forwarding windows; no device I/O.
The existing CAP-loop R8 already holds the same root repeatedly materialized
by its final ten handlers. Preserve those handlers with MOV/BL/B, and use the
resulting space in that same function for three generic forwarding entries.
"""
import argparse,json,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB
from build_cp_precapture_gateways import build as frame_reference_build

def build(cp,out):
    out.mkdir(exist_ok=False);raw=cp.read_bytes();base=0x108000
    first=frame_reference_build(cp,out/'frame-reference')
    windows=list(first['windows']);decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB);engine=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    def asm(text,address):return bytes(engine.asm(text,addr=address)[0])
    prologue=list(decoder.disasm(raw[0x4590f8-base:0x459122-base],0x4590f8))
    assert any(i.mnemonic=='movw' and i.op_str=='r8, #0x332c' for i in prologue)
    assert any(i.mnemonic=='movt' and i.op_str=='r8, #0x1a2' for i in prologue)
    begin,end=0x4592f2,0x45937e
    packed=bytearray();handlers=[];new_table=bytearray(raw[0x459172-base:0x459186-base])
    for index,command in enumerate(range(0xd00f,0xd019)):
        table_offset=0x459154-base+2*(command-0xd000)
        original=0x459154+2*struct.unpack_from('<H',raw,table_offset)[0]
        decoded=list(decoder.disasm(raw[original-base:original-base+14],original))
        assert [(i.mnemonic,i.op_str) for i in decoded[:2]]==[('movw','r0, #0x332c'),('movt','r0, #0x1a2')]
        assert len(decoded)==4 and decoded[2].mnemonic=='bl' and decoded[3].op_str=='#0x459384'
        target=int(decoded[2].op_str[1:],16);destination=begin+len(packed)
        code=asm('mov r0,r8;bl '+hex(target)+';b 0x459384',destination)
        assert len(code)==8
        packed.extend(code);struct.pack_into('<H',new_table,2*index,(destination-0x459154)//2)
        handlers.append(dict(command=command,original=original,forwarding=destination,native_target=target))
    entries={}
    for name,slot,fallback,offset in (('release',0x1209fe0,0xbec02a,0),('selection',0x1209fe4,0xae117c,0),('notice',0x1209fe4,0xae3cca,4)):
        address=begin+len(packed);entries[name]=address
        text=['ldr r3,entry_word','ldr r3,[r3]','cbz r3,fallback']
        if offset:text.append('adds r3,#4')
        text+=['bx r3','fallback:b.w '+hex(fallback),'.align 2','entry_word:.word '+hex(slot)]
        packed.extend(asm(';'.join(text),address))
    if len(packed)>end-begin:raise ValueError('Native forwarding block exceeds the reviewed CAP handlers')
    packed.extend(b'\x00\xbf'*((end-begin-len(packed))//2))
    def window(name,address,data):
        before=raw[address-base:address-base+len(data)]
        windows.append(dict(name=name,address=address,offset=address-base,bytes=len(data),before=before.hex(),after=data.hex()))
    window('native_CAP_handlers_and_forwarders',begin,bytes(packed))
    window('native_CAP_handler_table',0x459172,bytes(new_table))
    calls=((0x45913a,0xbec02a,'release'),(0xae22ce,0xae117c,'selection'),
        (0xae235c,0xae3cca,'notice'),(0xae23da,0xae3cca,'notice'))
    for address,original,name in calls:
        instruction=next(decoder.disasm(raw[address-base:address-base+4],address))
        assert instruction.mnemonic=='bl' and instruction.op_str=='#'+hex(original)
        code=asm('bl '+hex(entries[name]),address);assert len(code)==4
        window(name+'_call_'+hex(address),address,code)
    spans=sorted((w['address'],w['address']+w['bytes']) for w in windows)
    assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    restored=bytearray(raw)
    for w in windows:restored[w['offset']:w['offset']+w['bytes']]=bytes.fromhex(w['after'])
    for w in windows:restored[w['offset']:w['offset']+w['bytes']]=bytes.fromhex(w['before'])
    assert bytes(restored)==raw
    report=dict(camera_IO=False,windows=windows,changed_bytes=sum(w['bytes'] for w in windows),
        handler_forwarding=handlers,entries=entries,original_CAP_free_entry=0x459384,
        native_handlers_preserved=True,extra_runtime_region=False,fixed_bootstrap_changed=False,
        platform_directory_required=True,exact_inverse=True,installed=False)
    (out/'gateways.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();print(json.dumps(build(args.cp,args.output),indent=2))
