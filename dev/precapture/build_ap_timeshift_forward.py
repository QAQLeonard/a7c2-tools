"""Build the native AP listener component and source-bound C2 operation map.

No process attachment, image changes, receive hook or device write. This
does not supply outer transport or end-main SDK bookkeeping.
"""
import argparse,json
from pathlib import Path
import struct
import numpy as np
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from support.build import compile_shared

def build(zig,ap,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent;raw=ap.read_bytes();d=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    rows=[]
    for nid,entry in zip(range(0x101f,0x1023),(0x35309d4,0x3530b90,0x3530d4c,0x3530f08)):
        address=None;guard=None;slot=None
        for i in d.disasm(raw[entry:entry+84],entry):
            if i.mnemonic=='adrp' and i.op_str.startswith('x0, #'):address=int(i.op_str.split('#')[1],16)
            elif i.mnemonic=='add' and i.op_str.startswith('x0, x0, #'):address+=int(i.op_str.split('#')[1],16)
            elif i.mnemonic=='bl' and i.op_str=='#0x3513fe0':guard=address
            elif i.mnemonic=='ldr' and i.op_str.startswith('x1, [x0, #'):slot=address+int(i.op_str.split('#')[1].rstrip(']'),16)
        if guard is None or slot is None:raise ValueError('Unqualified native listener '+hex(nid))
        rows.append(dict(nid=nid,registration=entry,guard=guard,slot=slot))
    elf=out/'ap-timeshift-forward.elf';compile_shared(zig,'aarch64',elf,[root/'ap_timeshift_forward.c'])
    # Native enum records are {u32 value,u32 length,char*}; locate the exact
    # semantic name through its original ELF relocation, never donor numbers.
    name=b'INFRA_NOTIFY_TIMESHIFT_END_MAINCAP';name_offset=raw.index(name)
    with ap.open('rb') as f:
        e=ELFFile(f);segments=[s for s in e.iter_segments() if s['p_type']=='PT_LOAD']
        def file_offset(address):
            for s in segments:
                if s['p_vaddr']<=address<s['p_vaddr']+s['p_filesz']:
                    return s['p_offset']+address-s['p_vaddr']
            raise ValueError('Unmapped native enum record')
        name_address=next(s['p_vaddr']+name_offset-s['p_offset'] for s in segments
            if s['p_offset']<=name_offset<s['p_offset']+s['p_filesz'])
        rel=e.get_section_by_name('.rela.dyn');a=np.frombuffer(rel.data(),dtype=[('offset','<u8'),('info','<u8'),('addend','<i8')])
        refs=a[a['addend']==name_address]
        if len(refs)!=1:raise ValueError('Native end-main enum record differs')
        infra_code=struct.unpack_from('<I',raw,file_offset(int(refs[0]['offset'])-8))[0]
    native_wait={i.address:(i.mnemonic,i.op_str) for i in d.disasm(raw[0x3532ffc:0x3533030],0x3532ffc)}
    assert native_wait[0x3533018]==('strb','wzr, [x0, #0x600]')
    assert native_wait[0x3533020]==('add','x0, x0, #0x5d0')
    assert native_wait[0x3533024]==('bl','#0x165d990')
    report=dict(camera_IO=False,native_listener_operations=dict(allocate=0x2dafe04,release=0x2dafe14,enter=0x3513fe0,leave=0x352ddd0),
        listeners=rows,original_registered_C2_listener_ownership=True,receive_hook_installed=False,
        end_main_operations=dict(guard=0x9116870,pending=0x9116600,condition=0x91165d0,
            enter=0x1794224,leave=0x1794280,notify_waiters=0x165d990,post_infra=0x2db0570,infra_code=infra_code),
        end_main_SDK_bookkeeping_supplied=True,complete_precapture=False)
    (out/'profile.private.json').write_text(json.dumps(report,indent=2));return report

def receive_profile(ap,profile,out):
    """Describe the same native import boundary for a retained companion."""
    with ap.open('rb')as stream:
        image=ELFFile(stream)
        def image_bytes(address,count):
            segment=next(s for s in image.iter_segments()if s['p_type']=='PT_LOAD'and
                s['p_vaddr']<=address<address+count<=s['p_vaddr']+s['p_filesz'])
            at=segment['p_offset']+address-segment['p_vaddr']
            stream.seek(at);return stream.read(count)
        plt=image.get_section_by_name('.plt');rel=image.get_section_by_name('.rela.plt');sy=image.get_section(rel['sh_link'])
        imports={sy.get_symbol(x['r_info_sym']).name:(plt['sh_addr']+32+16*i,x['r_offset'])
            for i,x in enumerate(rel.iter_relocations())}
        free_plt,free_slot=imports['osal_free_msg']
        if(free_plt,free_slot)!=(0x1660350,0x5bc29b0):raise ValueError('Native free import differs')
        native=profile['native_listener_operations'];end=profile['end_main_operations']
        values=dict(FREE_PLT=free_plt,FREE_SLOT=free_slot,FREE_CALL=0x35316cc,FREE_CALL_RETURN=0x35316dc,
            LAZY_PLT=plt['sh_addr'],MESSAGE_ORIGIN=0x165f720,
            ALLOCATE=native['allocate'],RELEASE=native['release'],ENTER=native['enter'],LEAVE=native['leave'],
            CAPTURE_GUARD=end['guard'],CAPTURE_PENDING=end['pending'],CAPTURE_CONDITION=end['condition'],
            CAPTURE_ENTER=end['enter'],CAPTURE_LEAVE=end['leave'],CAPTURE_NOTIFY=end['notify_waiters'],
            INFRA_POST=end['post_infra'],INFRA_END_MAIN=end['infra_code'])
        text=''.join('#define AP_TIMESHIFT_'+key+' '+hex(value)+'u\n'for key,value in values.items())
        for name,address,count in(('free_plt',free_plt,16),('free_call',0x35316cc,20)):
            text+='static const unsigned char ap_timeshift_'+name+'[]={'+','.join(map(str,image_bytes(address,count)))+'};\n'
        for key in('guard','slot'):
            text+='static const uintptr_t ap_timeshift_'+key+'s[]={'+','.join(hex(x[key])+'u'for x in profile['listeners'])+'};\n'
    (out/'ap_timeshift_receive_profile.h').write_text(text)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','ap','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(build(a.zig,a.ap,a.output),indent=2))
