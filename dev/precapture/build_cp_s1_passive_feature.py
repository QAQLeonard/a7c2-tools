"""Build an independent S1 observer; no hardware access or capture controls."""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.build import compile_shared
from support.elf import check_integer_isa


def profile(cp,out):
    raw=cp.read_bytes();base=0x108000
    addresses=dict(ROOT=0x1a52b38,OBJECT0=0x1a52bd0,OBJECT1=0x1a52b44,
                   VTABLE0=0xe77a94,VTABLE1=0xe77ba0,REGISTER=0x4b3e51,
                   DISPATCH=0x4b3e90,LENGTH=0xbec28f,ORIGIN=0xbec02b)
    lines=''.join('#define S1_'+k+' '+hex(v)+'u\n' for k,v in addresses.items())
    for i in range(2):
        methods=struct.unpack_from('<3I',raw,addresses['VTABLE'+str(i)]-base)
        expected=(0xb1ffbb,0xb1ffa9,0xb1ffab) if i==0 else (0x4b58b1,0xb2093b,0xb2093d)
        assert methods==expected
        for key,value in zip(('METHOD','DESTRUCTOR','DELETING'),methods):lines+='#define S1_'+key+str(i)+' '+hex(value)+'u\n'
    for name,at,size in [('register_prefix',0x4b3e50,16),('dispatch_prefix',0x4b3e90,68)]:
        words=struct.unpack_from('<'+str(size//4)+'I',raw,at-base)
        lines+='static const unsigned '+name+'[]={'+','.join(hex(v)+'u' for v in words)+'};\n'
    (out/'s1_native_profile.h').write_text(lines)


def build(zig,cp,out):
    out.mkdir(exist_ok=False);profile(cp,out);root=Path(__file__).parent
    elf=out/'s1-passive.elf'
    compile_shared(zig,'arm',elf,[root/'cp_s1_passive_feature.c'],optimization='-O2',
                   extra_flags=['-I'+str(out),'-fvisibility=hidden'])
    with elf.open('rb') as stream:
        e=ELFFile(stream);check_integer_isa(e,'arm')
        assert not any(s.num_relocations() for s in e.iter_sections() if s['sh_flags']&2 and s['sh_type'] in ('SHT_REL','SHT_RELA'))
        assert not any(s['sh_size'] for s in e.iter_sections() if s['sh_flags']&3==3
                       and not (s.name=='.dynamic' or s.name=='.relro_padding' and s['sh_type']=='SHT_NOBITS'))
        sections=[s for s in e.iter_sections() if s.name in ('.text','.rodata') and s['sh_size']]
        begin=min(s['sh_addr'] for s in sections);end=max(s['sh_addr']+s['sh_size'] for s in sections)
        code=bytearray(end-begin)
        for s in sections:code[s['sh_addr']-begin:s['sh_addr']-begin+s['sh_size']]=s.data()
        symbols={s.name:s['st_value']-begin for s in e.get_section_by_name('.symtab').iter_symbols()}
        exports={n:symbols[n] for n in ('cp_s1_initialize','cp_s1_request')}
    (out/'s1-passive.code.bin').write_bytes(code)
    result=dict(schema='S1_PASSIVE_FEATURE/1',camera_IO=False,code_bytes=len(code),state_bytes=4096,
                exports=exports,ELF_code_origin=begin,implicit_mutable_state_bytes=0,
                capture_controls=False,frame_ownership_changes=False,installed=False)
    (out/'feature.private.json').write_text(json.dumps(result,indent=2));return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','cp','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(build(a.zig,a.cp,a.output))
