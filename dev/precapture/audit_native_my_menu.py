"""Original My Menu getter,ID lookup and setter argument ABI,offline only.

Locks,API recording and persistence are boundaries. Getter read slices do
not manufacture lock success. Lookup nodes explicitly copy original pairs.
"""
import argparse,io,json,struct,hashlib
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UcError
from unicorn import arm64_const as A
RAM,STACK,STOP=0x100000000,0x200000000,0x300000000
GETTERS=(0x287e528,0x287e550,0x287e578,0x287e5a0,0x287e5c8,0x287e5f0)
def audit(path):
    raw=path.read_bytes();u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    elf=ELFFile(io.BytesIO(raw));mapped=[]
    for s in elf.iter_segments():
        if s['p_type']!='PT_LOAD':continue
        lo=s['p_vaddr']&~4095;hi=(s['p_vaddr']+s['p_memsz']+4095)&~4095
        assert not any(lo<last and first<hi for first,last in mapped)
        u.mem_map(lo,hi-lo);mapped.append((lo,hi))
        u.mem_write(s['p_vaddr'],s.data())
    for p,n in ((RAM,0x8000),(STACK,0x8000),(STOP,4096)):u.mem_map(p,n)
    stops=set();seen=[]
    def code(cpu,pc,n,_):
        if pc in stops:seen.append(pc);cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,code)
    def run(pc,boundaries=(),args=(),fresh=False):
        nonlocal stops
        stops={STOP,*boundaries};seen.clear()
        if fresh:u.reg_write(A.UC_ARM64_REG_SP,STACK+0x7000);u.reg_write(A.UC_ARM64_REG_LR,STOP)
        for i,v in enumerate(args):u.reg_write(getattr(A,f'UC_ARM64_REG_X{i}'),v)
        try:u.emu_start(pc,0xffffffffffffffff,count=10000)
        except UcError as e:raise RuntimeError('Original menu audit stopped at '+hex(u.reg_read(A.UC_ARM64_REG_PC))) from e
        assert len(seen)==1 and u.reg_read(A.UC_ARM64_REG_PC)==seen[0]
        return seen[0]
    arrays=[]
    for group,fn in enumerate(GETTERS):
        assert run(fn,fresh=True)==STOP;pointer=u.reg_read(A.UC_ARM64_REG_X0);arrays.append(pointer)
        u.mem_write(pointer,struct.pack('<7I',*(100+group*7+i for i in range(7))))
    cases=[]
    for group in range(6):
        for item in range(7):
            assert run(0x2237204,(0x2e06cc0,),args=(0,group,item),fresh=True)==0x2e06cc0
            assert run(0x223722c,(0x2e068cc,))==0x2e068cc
            assert run(0x223725c)==STOP
            assert u.reg_read(A.UC_ARM64_REG_W0)==100+group*7+item
            cases.append(dict(group=group,item=item,native_getter_loaded_exact_cell=True,lock_services_executed=False))
    for group,item,value in ((0,0,926),(2,3,941),(5,6,949)):
        u.mem_write(RAM,bytes(8)) # public wrapper reads only receiver word0.
        assert run(0x25f32f0,(0x368312c,),args=(RAM,group,item,value),fresh=True)==0x368312c
        assert u.reg_read(A.UC_ARM64_REG_W0)==0x38fe and u.reg_read(A.UC_ARM64_REG_X2)==3
        descriptors=u.reg_read(A.UC_ARM64_REG_X1);values=[]
        for i in range(3):
            size,pointer=struct.unpack('<2Q',u.mem_read(descriptors+16*i,16));assert size==4
            values.append(struct.unpack('<I',u.mem_read(pointer,4))[0])
        assert values==[group,item,value]
        cases.append(dict(setter_arguments=values,native_public_wrapper_descriptor_order_verified=True,
            native_recording_lock_and_persistence_executed=False))
    # Original item->native-menu map uses a source-defined std::map node ABI.
    # These fixture nodes are explicit,not a supplied successful method result.
    obj,node=RAM+0x1000,RAM+0x2000
    vtable=struct.unpack_from('<Q',raw,0x5b56f28-0x10000)[0]+16
    predicate_slot=vtable+0x208;predicate=None
    for section in elf.iter_sections():
        if section['sh_type']!='SHT_RELA':continue
        for relocation in section.iter_relocations():
            if relocation['r_offset']==predicate_slot:
                assert relocation['r_info_type']==1027;predicate=relocation['r_addend'];break
        if predicate is not None:break
    assert predicate;u.mem_write(predicate_slot,struct.pack('<Q',predicate))
    u.mem_write(0x5b76620,struct.pack('<Q',obj))
    u.mem_write(obj,bytes(64));u.mem_write(obj+16,struct.pack('<Q',node))
    lookup=[]
    for mid,descriptor in ((0x118,0x59e4108),(0x119,0x5a31160),(0x11a,0x59fa790)):
        offset=descriptor-0x10000;count=struct.unpack_from('<I',raw,offset+0x54)[0]
        table=struct.unpack_from('<Q',raw,offset+0x58)[0]-0x10000
        for i in range(count):
            item=struct.unpack_from('<I',raw,table+i*0xb8+4)[0]
            pair=struct.pack('<2I',item,mid);source=raw.find(pair,0x36f0000,0x51a6cff);assert source>=0
            u.mem_write(node,bytes(64));u.mem_write(node+8,struct.pack('<Q',obj+8));u.mem_write(node+32,pair)
            assert run(0x1b6dcb4,(predicate,),args=(item,),fresh=True)==predicate
            assert u.reg_read(A.UC_ARM64_REG_W1)==mid
            lookup.append(dict(item_ID=item,native_menu_ID=mid,source_pair_FILE=source,
                native_lookup_reached_original_availability_predicate=True,availability_or_registration_executed=False))
    return dict(schema='OFFLINE_ORIGINAL_MY_MENU_ABI_AND_SETTING_IDS/1',camera_IO=False,
        source_sha256=hashlib.sha256(raw).hexdigest(),getter_and_setter_cases=cases,lookup_cases=lookup,
        original_setter_or_persistence_executed=False,physical_menu_visibility_proven=False,
        registration_uses_setting_item_IDs_not_group_ID_118=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--ap',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    report=audit(a.ap)
    with a.output.open('x',encoding='utf-8') as f:json.dump(report,f,indent=2)
    print('42 original getters,3 public setter argument cases and25 native ID lookup boundaries;no camera or persistence')
if __name__=='__main__':main()
