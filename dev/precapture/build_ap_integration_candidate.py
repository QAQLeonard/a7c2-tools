"""Own declared AP menu trampoline and callback slot,offline candidate only.

Extend the RX PT_LOAD into verified ELF padding;never infer
ownership from zero bytes. The single original BL remains a BL,with its normal
return address. A null callback ALWAYS calls the unmodified native sender.
No USB,live code patch,loader invocation or capture occurs.
"""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from keystone import Ks,KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN

CALL,SENDER=0x2dfdb00,0x36e9048
RECORD_CALL,RECORD_ORIGINAL=0x357cbec,0x165e280


def construct(original,current):
    if len(original)!=len(current):raise ValueError('Source AP file extent differs')
    elf=ELFFile(io.BytesIO(original));live=ELFFile(io.BytesIO(current))
    if elf['e_machine']!='EM_AARCH64' or elf['e_type']!='ET_DYN' or not elf.little_endian:
        raise ValueError('Original AArch64 AP ELF required')
    ph=list(elf.iter_segments());active=list(live.iter_segments())
    if len(ph)!=len(active) or any(dict(a.header)!=dict(b.header) for a,b in zip(ph,active)):
        raise ValueError('Existing AP program headers differ')
    rx=next((i,p) for i,p in enumerate(ph) if p['p_type']=='PT_LOAD' and p['p_flags']==5)
    rw=next((i,p) for i,p in enumerate(ph) if p['p_type']=='PT_LOAD' and p['p_flags']==6)
    ri,r=rx;wi,w=rw
    if r['p_vaddr']!=0 or r['p_offset']!=0 or r['p_filesz']!=r['p_memsz']:
        raise ValueError('Original AP RX coordinates differ')
    if not 0<=CALL<CALL+4<=r['p_filesz'] or not 0<=RECORD_CALL<RECORD_CALL+4<=r['p_filesz']:
        raise ValueError('Native call outside RX')
    start=(r['p_filesz']+15)&~15
    # Fixed13-instruction stub,then an aligned owned callback literal.
    owned=(start+13*4+7)&~7
    ks=Ks(KS_ARCH_ARM64,KS_MODE_LITTLE_ENDIAN)
    asm=lambda text,at:bytes(ks.asm(text,addr=at)[0])
    if current[CALL:CALL+4]!=asm(f'bl {SENDER:#x}',CALL):
        raise ValueError('Original menu sender call changed')
    source=';'.join(('stp x29,x30,[sp,#-16]!','mov x29,sp',
        f'adrp x16,{owned&~4095:#x}',f'add x16,x16,#{owned&4095}',
        'ldar x17,[x16]','cbz x17,fallback',
        f'adrp x2,{SENDER&~4095:#x}',f'add x2,x2,#{SENDER&4095}',
        'blr x17','b done','fallback:',f'bl {SENDER:#x}','done:',
        'ldp x29,x30,[sp],#16','ret'))
    stub=asm(source,start)
    if len(stub)!=13*4:raise ValueError('Unexpected trampoline instruction extent')
    stub+=bytes(owned-start-len(stub))+bytes(8)
    end=start+len(stub)
    record_start=(end+15)&~15
    record_owned=(record_start+13*4+7)&~7
    if current[RECORD_CALL:RECORD_CALL+4]!=asm(f'bl {RECORD_ORIGINAL:#x}',RECORD_CALL):
        raise ValueError('Original RecordStill call changed')
    record_source=';'.join(('stp x29,x30,[sp,#-16]!','mov x29,sp',
        f'adrp x16,{record_owned&~4095:#x}',f'add x16,x16,#{record_owned&4095}',
        'ldar x17,[x16]','cbz x17,fallback',
        f'adrp x2,{RECORD_ORIGINAL&~4095:#x}',f'add x2,x2,#{RECORD_ORIGINAL&4095}',
        'blr x17','b done','fallback:',f'bl {RECORD_ORIGINAL:#x}','done:',
        'ldp x29,x30,[sp],#16','ret'))
    record_stub=asm(record_source,record_start)
    if len(record_stub)!=52:raise ValueError('Unexpected RecordStill bridge extent')
    record_stub+=bytes(record_owned-record_start-len(record_stub))+bytes(8)
    end=record_start+len(record_stub)
    if current[start:end]!=original[start:end] or any(original[start:end]):
        raise ValueError('Declared extension has conflicting source bytes')
    for page_size in (4096,65536):
        if ((end+page_size-1)&~(page_size-1))!=((r['p_vaddr']+r['p_memsz']+page_size-1)&~(page_size-1)):
            raise ValueError('Trampoline changes original RX mapping-page extent')
    if end>w['p_offset']:raise ValueError('Declared trampoline overlaps original RW file data')
    for section in elf.iter_sections():
        if section['sh_size']:
            first=section['sh_offset'];last=first+section['sh_size']
            if section['sh_type']!='SHT_NOBITS' and start<last and first<end:
                raise ValueError('Trampoline overlaps an existing allocated section')
    writes=[(CALL,asm(f'bl {start:#x}',CALL)),(start,stub),
        (RECORD_CALL,asm(f'bl {record_start:#x}',RECORD_CALL)),(record_start,record_stub),
        (elf['e_phoff']+ri*elf['e_phentsize']+32,struct.pack('<Q',end)),
        (elf['e_phoff']+ri*elf['e_phentsize']+40,struct.pack('<Q',end))]
    ordered=sorted(writes)
    if any(at+len(data)>following for (at,data),(following,_) in zip(ordered,ordered[1:])):
        raise ValueError('AP candidate windows overlap')
    target=bytearray(current)
    for at,data in writes:target[at:at+len(data)]=data
    inverse=bytearray(target)
    for at,data in writes:inverse[at:at+len(data)]=current[at:at+len(data)]
    assert bytes(inverse)==current and len(target)==len(current)
    return bytes(target),dict(schema='OFFLINE_DECLARED_AP_MENU_INTEGRATION/1',camera_IO=False,
        source_sha256=hashlib.sha256(current).hexdigest(),target_sha256=hashlib.sha256(target).hexdigest(),
        call_RVA=CALL,sender_RVA=SENDER,trampoline_RVA=start,trampoline_bytes=len(stub),
        owned_callback_RVA=owned,owned_callback_bytes=8,default_null_forwards_original=True,
        record_call_RVA=RECORD_CALL,record_original_RVA=RECORD_ORIGINAL,
        record_trampoline_RVA=record_start,record_trampoline_bytes=len(record_stub),
        record_callback_RVA=record_owned,record_observer_only=True,
        callback_slot_requires_mprotect=True,original_RW_and_BSS_unchanged=True,
        file_extent_unchanged=True,original_mapping_page_extent_unchanged=True,exact_inverse=True,
        loaded_or_installed=False,complete_precapture=False,
        windows=[dict(offset=at,before=current[at:at+len(data)].hex(),after=data.hex()) for at,data in writes])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('original-ap','current-ap','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();target,report=construct(a.original_ap.read_bytes(),a.current_ap.read_bytes())
    a.output.mkdir(exist_ok=False)
    (a.output/'candidate-ap.private.bin').write_bytes(target)
    (a.output/'inverse-ap.private.bin').write_bytes(a.current_ap.read_bytes())
    (a.output/'candidate.private.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print('AP menu trampoline and declared callback slot built;not installed')


if __name__=='__main__':main()
