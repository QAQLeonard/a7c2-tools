"""Execute A1's original callback member construction on explicit fixtures.

Map ELF segments/defined relocations, supply standard allocation/memory
actors, and stop before callback registration or any unmodeled import.
This extracts native members; it does not initialize a camera or publish
events. Base-class construction is outside the selected native slice.
"""
import argparse,json,struct
from pathlib import Path
import numpy as np
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn import arm64_const as R

def audit(path,out):
    out.mkdir(exist_ok=False);raw=path.read_bytes();u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    with path.open('rb') as f:
        e=ELFFile(f);rs=e.get_section_by_name('.rela.dyn')
        rel=np.frombuffer(rs.data(),dtype=[('offset','<u8'),('info','<u8'),('addend','<i8')]);sy=e.get_section(rs['sh_link'])
        sym=np.frombuffer(sy.data(),dtype=[('name','<u4'),('info','u1'),('other','u1'),('index','<u2'),('value','<u8'),('size','<u8')])
        for seg in e.iter_segments():
            if seg['p_type']!='PT_LOAD':continue
            va,fo,n,mem=map(int,(seg['p_vaddr'],seg['p_offset'],seg['p_filesz'],seg['p_memsz']))
            start=va&~4095;size=(va-start+mem+4095)&~4095;data=bytearray(size)
            data[va-start:va-start+n]=raw[fo:fo+n];words=np.frombuffer(data,dtype='<u8')
            rr=rel[(rel['offset']>=va)&(rel['offset']+8<=va+mem)&((rel['offset']&7)==0)];kind=rr['info']&0xffffffff
            loc=rr[kind==1027];words[((loc['offset']-start)//8).astype(np.int64)]=loc['addend'].astype(np.uint64)
            loc=rr[kind==257];si=(loc['info']>>32).astype(np.int64);defined=sym['index'][si]!=0;loc=loc[defined];si=si[defined]
            words[((loc['offset']-start)//8).astype(np.int64)]=sym['value'][si]+loc['addend'].astype(np.uint64)
            u.mem_map(start,size);u.mem_write(start,bytes(data))
        plt=e.get_section_by_name('.plt');rp=e.get_section_by_name('.rela.plt');sp=e.get_section(rp['sh_link'])
        imports={int(plt['sh_addr'])+32+16*i:sp.get_symbol(x['r_info_sym']).name for i,x in enumerate(rp.iter_relocations())}
    parent,param,stack,heap=0x4000000000,0x4000010000,0x4100000000,0x4200000000
    for at,n in ((parent,0x4000),(param,4096),(stack,0x10000),(heap,0x100000)):u.mem_map(at,n)
    u.reg_write(R.UC_ARM64_REG_CPACR_EL1,3<<20)
    s=dict(stop=None,next=heap,imports=[],allocations={},frees=0)
    def finish(cpu,value):
        cpu.reg_write(R.UC_ARM64_REG_X0,value);cpu.reg_write(R.UC_ARM64_REG_PC,cpu.reg_read(R.UC_ARM64_REG_X30))
    def hook(cpu,at,size,_):
        if at==0x3037938:
            s['stop']=dict(kind='before_native_registration',PC=hex(at));cpu.emu_stop();return
        if at not in imports:return
        name=imports[at];a=[cpu.reg_read(getattr(R,'UC_ARM64_REG_X'+str(i))) for i in range(4)]
        s['imports'].append(dict(name=name,arguments=a))
        if name in ('_Znwm','_Znam'):
            value=s['next'];s['next']+=(a[0]+15)&~15;s['allocations'][value]=a[0];finish(cpu,value)
        elif name in ('_ZdlPv','_ZdaPv','_ZdlPvm'):
            if a[0]:del s['allocations'][a[0]];s['frees']+=1
            finish(cpu,0)
        elif name=='_ZNSt18condition_variableC1Ev':finish(cpu,a[0])
        elif name in ('memcpy','memmove'):
            cpu.mem_write(a[0],bytes(cpu.mem_read(a[1],a[2])));finish(cpu,a[0])
        elif name=='memset':cpu.mem_write(a[0],bytes([a[1]&255])*a[2]);finish(cpu,a[0])
        else:
            s['stop']=dict(kind='unmodeled_import',name=name,PC=hex(at),arguments=a);cpu.emu_stop()
    def invalid(cpu,access,at,size,value,_):
        s['stop']=dict(kind='unmapped',PC=hex(cpu.reg_read(R.UC_ARM64_REG_PC)),address=hex(at),bytes=size);return False
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    for reg,value in ((R.UC_ARM64_REG_X19,parent),(R.UC_ARM64_REG_X20,param),(R.UC_ARM64_REG_X21,0x56b2000),
            (R.UC_ARM64_REG_X22,stack+0x8070),(R.UC_ARM64_REG_X29,stack+0x8000),(R.UC_ARM64_REG_SP,stack+0x8000)):
        u.reg_write(reg,value)
    try:u.emu_start(0x30370e8,0xffffffffffffffff,count=200000)
    except Exception as ex:s['error']=str(ex)
    s['members']={hex(off):[hex(x) for x in struct.unpack('<5Q',u.mem_read(parent+off,40))] for off in (0x650,0x678,0x6a0,0x6c8)}
    s['camera_IO']=False;s['scope']='original member-construction slice; base ctor and system environment not executed'
    (out/'report.private.json').write_text(json.dumps(s,indent=2))
    return {k:v for k,v in s.items() if k not in ('imports','allocations')}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('donor','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(audit(a.donor,a.output),indent=2))
