"""Read-only disassembly of original ELF source and direct A64 callers."""
import struct
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

class Image:
    def __init__(self,path):
        with path.open('rb')as f:
            e=ELFFile(f);self.segments=[(s['p_vaddr'],s['p_flags'],s.data())for s in e.iter_segments()if s['p_type']=='PT_LOAD']
            ds=e.get_section_by_name('.dynsym');ss=list(ds.iter_symbols())
            self.symbols={s.name:dict(s.entry)for s in ss};self.names={s['st_value']:s.name for s in ss if s['st_value']}
            plt=e.get_section_by_name('.plt');rel=e.get_section_by_name('.rela.plt')
            self.plt={ds.get_symbol(r['r_info_sym']).name:plt['sh_addr']+32+16*i for i,r in enumerate(rel.iter_relocations())}if rel and plt else{}
            self.names.update({v:k for k,v in self.plt.items()})
        self.md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def data(self,at,size):
        for base,flags,data in self.segments:
            if base<=at<base+len(data):return data[at-base:at-base+size]
        raise ValueError(hex(at))
    def show(self,at,size):
        rows=[]
        for a,z,m,o in self.md.disasm_lite(self.data(at,size),at):
            label=self.names.get(int(o[1:],16),'')if m in('bl','b')and o.startswith('#')else''
            rows.append(f'{a:08x} {m:8} {o} {label}')
        return '\n'.join(rows)
    def callers(self,target):
        rows=[]
        for base,flags,data in self.segments:
            if not flags&1:continue
            for off in range(0,len(data)-3,4):
                word=struct.unpack_from('<I',data,off)[0]
                if word&0xfc000000!=0x94000000:continue
                imm=word&0x3ffffff
                if imm&0x2000000:imm-=0x4000000
                if base+off+imm*4==target:rows.append(base+off)
        return rows
