"""Build a memory-only CP bootstrap and exact inverse, offline.

Reverts only declared retired pre-capture windows, preserving later edits
elsewhere. The bootstrap uses its existing fixed entry footprint; requested
workspace is obtained from the original heap. No high 8KiB payload remains.
"""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from keystone import Ks,KS_ARCH_ARM,KS_MODE_ARM,KS_MODE_THUMB
from support.elf import check_integer_isa

BASE=0x108000

def construct(current,retired_windows,elf,out):
    out.mkdir(exist_ok=False);base=bytearray(current);ranges=[]
    for w in retired_windows:
        if w['file']!=0:continue
        at=w['offset'];old,new=bytes.fromhex(w['before']),bytes.fromhex(w['after'])
        actual=bytes(base[at:at+len(old)])
        if actual not in (old,new):raise ValueError('Retired-window conflict at '+hex(at))
        base[at:at+len(old)]=old;ranges.append((at,at+len(old)))
    def segment(offset):return struct.unpack_from('<3I',base,offset)
    _,text_size,text=segment(0x20124);_,ro_size,ro=segment(0x20130)
    _,data_size,data=segment(0x2013c);_,bss_size,bss=segment(0x20148)
    text_end=text+text_size;ro_end=ro+ro_size;state=data+data_size
    if (ro_end,data,state,bss)!=(0x10c6b84,0x10c7000,0x1209fa0,0x120a000):raise ValueError('Original segment/lease bounds differ')
    with elf.open('rb') as stream:
        image=ELFFile(stream);check_integer_isa(image,'thumb')
        if any(s['sh_size'] for s in image.iter_sections() if s.name in ('.data','.bss','.got','.got.plt')):raise ValueError('Bootstrap must have no implicit state')
        if any(s.num_relocations() for s in image.iter_sections() if s['sh_type'] in ('SHT_REL','SHT_RELA') and s['sh_flags']&2):raise ValueError('Unresolved bootstrap relocations')
        symbols={s.name:s['st_value'] for s in image.get_section_by_name('.symtab').iter_symbols()}
        end=symbols['heap_gateway_end'];entry=symbols['cp_heap_gateway'];payload=bytearray(end-ro_end)
        for s in image.iter_sections():
            if s['sh_flags']&2 and s['sh_size'] and ro_end<=s['sh_addr']<end:
                offset=s['sh_addr']-ro_end;payload[offset:offset+s['sh_size']]=s.data()
    if not entry&1 or not ro_end<=entry&~1<end or end>data:raise ValueError('Bootstrap exceeds its fixed entry region')
    if any(base[ro_end-BASE:data-BASE]) or any(base[state-BASE:bss-BASE]):raise ValueError('Declared extension conflicts with existing bytes')
    arm=Ks(KS_ARCH_ARM,KS_MODE_ARM);thumb=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    asm=lambda k,s,at:bytes(k.asm(s,addr=at)[0])
    if base[0x520:0x524]!=asm(arm,'bl 0x108768',BASE+0x520):raise ValueError('Original boot mapper call differs')
    if base[0x3ae6f4:0x3ae6f8]!=asm(thumb,'bl 0x4b3e90',BASE+0x3ae6f4):raise ValueError('Original S1 queue call differs')
    wrapper=asm(arm,';'.join(['push {r4,lr}','bl 0x108768','mrs r4,apsr',
        'push {r0,r1,r2,r3,r4,r12}','movw r0,#0x6000','movt r0,#0x10c',
        'mov r1,#4096','mov r2,r0','mov r3,#15','bl 0x108768',
        'pop {r0,r1,r2,r3,r4,r12}','msr APSR_nzcvq,r4','pop {r4,pc}']),text_end)
    if text_end+len(wrapper)>ro or any(base[text_end-BASE:text_end-BASE+len(wrapper)]):raise ValueError('Fixed boot bridge conflicts')
    target=bytearray(base)
    edits=[(text_end-BASE,wrapper),(ro_end-BASE,bytes(payload)+bytes(data-end)),
        (0x520,asm(arm,f'bl {text_end:#x}',BASE+0x520)),
        (0x20128,struct.pack('<I',text_size+len(wrapper))),
        (0x20134,struct.pack('<I',data-ro)),(0x20140,struct.pack('<I',data_size+96)),
        (0x3ae6f4,asm(thumb,f'bl {entry&~1:#x}',BASE+0x3ae6f4))]
    for offset,value in edits:target[offset:offset+len(value)]=value;ranges.append((offset,offset+len(value)))
    merged=[]
    for lo,hi in sorted(ranges):
        if merged and lo<=merged[-1][1]:merged[-1]=(merged[-1][0],max(hi,merged[-1][1]))
        else:merged.append((lo,hi))
    windows=[];inverse=bytearray(target)
    for lo,hi in merged:
        old,new=current[lo:hi],bytes(target[lo:hi])
        if old==new:continue
        windows.append(dict(offset=lo,bytes=hi-lo,before=old.hex(),after=new.hex()))
        inverse[lo:hi]=old
    assert bytes(inverse)==current and len(target)==len(current)
    for at in (0x35113a,0x37238e,0x3725c6,0x3ad304,0x3ad55a,0x51208c,0xa0612a,0xa09b78,0xa18122,0xb16bd6):
        assert target[at:at+4]==base[at:at+4]
    report=dict(schema='OFFLINE_CP_NATIVE_HEAP_GATEWAY/1',camera_IO=False,
        bootstrap_bytes=len(payload),state_bytes=96,entry=hex(entry),state=hex(state),
        mapper_wrapper=text_end,wrapper_bytes=len(wrapper),code_permissions='native flag15/read-only executable',
        allocation_permissions='original heap data;not execution-qualified',
        uses_high_8KiB_region=False,retired_precapture_hooks_restored=True,
        source_file_bytes=len(current),windows=windows,exact_inverse=True,
        native_heap_entry='0x618aec',native_heap_free='0x618b8c',
        memory_operations=['query','reserve','release'],sensor_or_RAW_control=False,installed=False)
    (out/'candidate-cp.private.bin').write_bytes(target);(out/'inverse-cp.private.bin').write_bytes(current)
    (out/'baseline-restored.private.bin').write_bytes(base)
    (out/'bootstrap.private.bin').write_bytes(payload);(out/'boot-wrapper.private.bin').write_bytes(wrapper)
    (out/'candidate.private.json').write_text(json.dumps(report,indent=2));return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('current-cp','retired-windows','elf','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=construct(a.current_cp.read_bytes(),json.loads(a.retired_windows.read_text()),a.elf,a.output)
    print(r['bootstrap_bytes'],'byte heap-only bootstrap;retired feature hooks restored;exact inverse;no camera IO')
if __name__=='__main__':main()
