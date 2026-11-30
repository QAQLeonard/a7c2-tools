"""Build a passive Frame/resource feature with one explicit state fixup."""
import argparse,json,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB
from unicorn.arm_const import UC_ARM_REG_LR,UC_ARM_REG_PC
from support.build import compile_shared
from support.elf import check_integer_isa


def profile(cp,out,stage_phase=5):
    raw=cp.read_bytes();base=0x108000
    start,end=0xa0c46a,0xa0d7b0
    instructions=list(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(raw[start:end+2],base+start))
    assert instructions[-1].mnemonic=='bx' and instructions[-1].op_str=='lr'
    assert {i.mnemonic for i in instructions}<={'movw','movt','movs','str','str.w','strd','bx'}
    u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(base,(len(raw)+4095)&~4095);u.mem_write(base,raw)
    u.mem_map(0x1a4f000,0x4000);u.mem_map(0x20000000,4096);u.reg_write(UC_ARM_REG_LR,0x20000001)
    u.emu_start(base+start|1,0x20000000,count=4000);assert u.reg_read(UC_ARM_REG_PC)==0x20000000
    if stage_phase==5:
        stage_address,stage_count=0x1a4fe38,10
    elif stage_phase==16:
        stage_address=struct.unpack_from('<I',raw,0x110eca4-base+24*16+12)[0]
        next_address=struct.unpack_from('<I',raw,0x110eca4-base+24*17+12)[0]
        stage_count=(next_address-stage_address)//20
        assert (stage_address,stage_count)==(0x1a5057c,2)
        # Original phase16 callback1 invokes the established CP->Liro notice.
        notice=struct.unpack('<5I',u.mem_read(stage_address+20,20))[2]&~1
        decoded=list(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(raw[notice-base:notice-base+24],notice))
        assert any(i.mnemonic=='b.w' and i.op_str=='#0x497654' for i in decoded)
    elif stage_phase==17:
        stage_address=struct.unpack_from('<I',raw,0x110eca4-base+24*17+12)[0]
        stage_count=8
        assert stage_address==0x1a505a4
        for index,tail in ((3,0x4820a2),(4,0x482174)):
            callback=struct.unpack('<5I',u.mem_read(stage_address+20*index,20))[2]&~1
            assert callback in (0x48201c,0x4820cc)
            instruction=next(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(raw[tail-base:tail-base+4],tail))
            assert instruction.mnemonic=='b.w' and instruction.op_str=='#0x497814'
    else:raise ValueError('Only qualified phase5, phase16 and RAW-message phase17 are supported')
    table=bytes(u.mem_read(stage_address,20*stage_count));frames=raw[0xe75694-base:0xe75694-base+16]
    addresses=dict(STAGE_TABLE=stage_address,STAGE_COUNT=stage_count,FRAME_VTABLE=0xe75694,FRAME_DROP=struct.unpack('<4I',frames)[3],
                   POOL_ROOT=0x1a8c558,POOL=0x22a4760,RESOURCE_ROOT=0x1a8c554,
                   RESOURCE_CALLBACK=0xc1e20b,MESSAGE_LENGTH=0xbec28f)
    header=''.join('#define FW_'+k+' '+hex(v)+'u\n' for k,v in addresses.items())
    arrays=dict(stage_table=table,frame_methods=frames,frame_type_header=raw[0xe75694-base-8:0xe75694-base],
        frame_drop_prefix=raw[(addresses['FRAME_DROP']&~1)-base:(addresses['FRAME_DROP']&~1)-base+32],
        resource_prefix=raw[0xc1e20a-base:0xc1e20a-base+32])
    for name,data in arrays.items():
        header+='static const unsigned '+name+'[]={'+','.join(hex(v)+'u' for v in struct.unpack('<'+str(len(data)//4)+'I',data))+'};\n'
    (out/'frame_watch_profile.h').write_text(header)
    return arrays,addresses


def build(zig,cp,out,stage_phase=5):
    out.mkdir(exist_ok=False);arrays,addresses=profile(cp,out,stage_phase);root=Path(__file__).parent
    elf=out/'frame-watch.elf';compile_shared(zig,'arm',elf,[root/'cp_frame_watch_feature.c'],optimization='-O2',
                   extra_flags=['-I'+str(out),'-fvisibility=hidden','-Wl,-z,max-page-size=4096'])
    with elf.open('rb') as stream:
        e=ELFFile(stream);check_integer_isa(e,'arm')
        assert not any(s.num_relocations() for s in e.iter_sections() if s['sh_flags']&2 and s['sh_type'] in ('SHT_REL','SHT_RELA'))
        for s in e.iter_sections():
            metadata=s.name=='.dynamic' or s.name=='.relro_padding' and s['sh_type']=='SHT_NOBITS'
            assert not(s['sh_flags']&3==3 and s['sh_size'] and not metadata),s.name
        content=[s for s in e.iter_sections() if s.name=='.text' or s.name.startswith('.rodata')]
        begin=min(s['sh_addr'] for s in content);end=max(s['sh_addr']+s['sh_size'] for s in content)
        code=bytearray(end-begin)
        for s in content:code[s['sh_addr']-begin:s['sh_addr']-begin+s['sh_size']]=s.data()
        symbols={s.name:s['st_value']-begin for s in e.get_section_by_name('.symtab').iter_symbols()}
        binding=symbols['frame_watch_state_word'];assert code[binding:binding+4]==bytes(4) and not binding&3
        exports={n:symbols[n] for n in ('cp_frame_watch_initialize','cp_frame_watch_request')}
    (out/'frame-watch.code.bin').write_bytes(code)
    result=dict(camera_IO=False,code_bytes=len(code),state_bytes=4096,ELF_code_origin=begin,exports=exports,
        code_file='frame-watch.code.bin',initialize_export='cp_frame_watch_initialize',request_export='cp_frame_watch_request',callback_mask=0x10000|((1<<addresses['STAGE_COUNT'])-1),
        state_binding=dict(offset=binding,bytes=4,before=0,source='feature-owned state allocation returned by begin'),
        callback_words=addresses['STAGE_COUNT']+1,native_processing_phase=stage_phase,
        native_CP_to_Liro_notice_observed=stage_phase in (16,17),native_RAW_message_path=stage_phase==17,
        frame_vtable_retained_until_boot=True,capture_control=False,installed=False)
    (out/'feature.private.json').write_text(json.dumps(result,indent=2));return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','cp','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--stage-phase',type=int,default=5)
    a=p.parse_args();print(build(a.zig,a.cp,a.output,a.stage_phase))
