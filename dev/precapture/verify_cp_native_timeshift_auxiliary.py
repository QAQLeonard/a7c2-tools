"""Execute donor auxiliary publication/inheritance and C2 native category.

The component owns only metadata. Heap and lock services are explicit actors;
this is not descriptor installation, original asynchronous mode delivery, DSP,
physical capture or a claim that the display fault is fixed.
"""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.elf import image_loader,MEM,STACK,STOP
from verify_cp_native_hook_pipeline import layout

FRAME,PARENT,SERVICE=0x38000000,0x39000000,0x3a000000

def verify(component,cp,donor,out):
    out.mkdir(exist_ok=False)
    names=('pc_timeshift_store_auxiliary','pc_timeshift_construct_auxiliary',
        'pc_parameter_bind_auxiliary','pc_parameter_read_auxiliary')
    u,symbols=image_loader(component,'arm',names)
    _,fields=layout(component,'pc_parameter_bindings')
    v=Uc(UC_ARCH_ARM,UC_MODE_THUMB);w=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    for cpu,path in ((v,donor),(w,cp)):
        raw=path.read_bytes();cpu.mem_map(0x108000,(len(raw)+4095)&~4095);cpu.mem_write(0x108000,raw)
    for cpu in (u,v,w):
        for at,n in ((FRAME,0x7000),(PARENT,0x7000),(SERVICE,4096),(STACK,0x4000),(STOP,4096),(MEM,0x10000)):
            for page in range(at,at+n,4096):
                if not any(lo<=page<=hi for lo,hi,_ in cpu.mem_regions()):cpu.mem_map(page,4096)
    state=dict(next=MEM+0x1000,depth=0,stop=())
    def put(cpu,at,value):cpu.mem_write(at,struct.pack('<I',value))
    def word(cpu,at):return struct.unpack('<I',cpu.mem_read(at,4))[0]
    def actor(cpu,at,size,_):
        if cpu is not u:
            if at in state['stop']:cpu.emu_stop()
            return
        a=cpu.reg_read(R.UC_ARM_REG_R0)
        if at==SERVICE:
            assert state['depth']==0
            value=state['next'];state['next']+=0x100
        elif at==SERVICE+4:raise AssertionError('Lifetime is covered by separate native DropReference suite')
        elif at==SERVICE+8:
            assert state['depth']==0;state['depth']=1;value=37
        elif at==SERVICE+12:
            assert state['depth']==1 and a==37;state['depth']=0;value=0
        else:return
        cpu.reg_write(R.UC_ARM_REG_R0,value);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    for cpu in (u,v,w):cpu.hook_add(UC_HOOK_CODE,actor)
    def module(name,*args):
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,value)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(symbols[name],STOP,count=10000)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP and state['depth']==0
        return u.reg_read(R.UC_ARM_REG_R0)
    def native(cpu,start,stops):
        state['stop']=stops;cpu.reg_write(R.UC_ARM_REG_SP,STACK+0x3000)
        cpu.emu_start(start|1,0xffffffff,count=1000)
        assert cpu.reg_read(R.UC_ARM_REG_PC) in stops
        return cpu.reg_read(R.UC_ARM_REG_PC)
    values=(0,1,8,16,17,32,33,0xffffffff)
    publication=inheritance=transitions=0
    for first,parent_present,previous,value in itertools.product((0,1),(0,1),values,values):
        u.mem_write(MEM,bytes(0x1000));state['next']=MEM+0x1000
        for delta,fn in ((0,SERVICE),(4,SERVICE+4)):put(u,MEM+fields['memory']+delta,fn)
        for delta,fn in ((0,SERVICE+8),(4,SERVICE+12)):put(u,MEM+fields['sync']+delta,fn)
        for cpu in (u,v):
            cpu.mem_write(FRAME,bytes(0x7000));cpu.mem_write(PARENT,bytes(0x7000))
        put(u,FRAME+0x66e8,2);u.mem_write(FRAME+0xbca,bytes([first]))
        put(u,FRAME+0x208,0x89abcdef);put(u,FRAME+0x5aa0,PARENT if parent_present else 0)
        put(u,FRAME+0x9c0,0x13579bdf)
        v.mem_write(FRAME+0xc12,bytes([first]));put(v,FRAME+0x5c28,PARENT if parent_present else 0)
        put(v,FRAME+0xa04,0x13579bdf);put(v,PARENT+0x55d0,previous)
        if parent_present:assert module('pc_parameter_bind_auxiliary',MEM,PARENT,previous)==0
        # Execute the donor's original constructor inheritance instructions.
        v.reg_write(R.UC_ARM_REG_R4,FRAME);v.reg_write(R.UC_ARM_REG_R8,FRAME+0x5c28)
        native(v,0xba03e6,(0xba03fc,))
        assert module('pc_timeshift_construct_auxiliary',MEM,FRAME,MEM+0x300)==0
        assert word(u,FRAME+0x208)==0x89abcdef and word(u,MEM+0x300)==(0 if first else 1)
        assert word(u,FRAME+0x9c0)==word(v,FRAME+0xa04)
        inheritance+=1
        # The donor nonfirst path requires its native parent to exist.
        if not first and not parent_present:continue
        v.reg_write(R.UC_ARM_REG_R11,FRAME);v.reg_write(R.UC_ARM_REG_R8,FRAME+0x5c28)
        v.reg_write(R.UC_ARM_REG_R5,value)
        boundary=native(v,0x4f3020,(0x4f303c,0x4f30a6,0x4f30be))
        status=module('pc_timeshift_store_auxiliary',MEM,FRAME,value)
        assert word(u,FRAME+0x9c0)==word(v,FRAME+0xa04)
        if parent_present:
            assert module('pc_parameter_read_auxiliary',MEM,PARENT,MEM+0x300)==1
            assert word(u,MEM+0x300)==word(v,PARENT+0x55d0)
        publication+=1
        if not first:
            # Compare candidate transition to the ORIGINAL C2 consumer's
            # category for each input, rather than applying donor's32 to C2.
            membership=[]
            for item in (value,previous):
                put(w,FRAME+0x9c0,item);w.reg_write(R.UC_ARM_REG_R10,FRAME)
                membership.append(native(w,0x4a9ef0,(0x4a9efa,0x4a9f20))==0x4a9f20)
            assert status==int(membership[0]!=membership[1])
            # Original donor branch is also exercised; differences for17..32
            # are expected due to the independently executed C2 enum bound.
            assert boundary==0x4f303c
            native(v,0x4f303c,(0x4f306c,0x4f30c0))
            transitions+=1
        else:assert status==0
    # Distinct owners retain distinct first-frame values in one live registry.
    assert module('pc_parameter_bind_auxiliary',MEM,PARENT,8)==0
    assert module('pc_parameter_bind_auxiliary',MEM,PARENT+0x1000,33)==0
    u.mem_write(FRAME+0xbca,b'\0')
    for parent,expected in ((PARENT,8),(PARENT+0x1000,33),(PARENT,8)):
        put(u,FRAME+0x5aa0,parent)
        assert module('pc_timeshift_construct_auxiliary',MEM,FRAME,MEM+0x300)==0
        assert word(u,FRAME+0x9c0)==expected
    result=dict(camera_IO=False,constructor_inheritance_cases=inheritance,
        donor_native_publication_cases=publication,C2_native_category_transition_cases=transitions,
        donor_native_constructor_and_first_publication_instructions_executed=True,
        original_C2_consumer_category_instructions_executed=True,
        real_Frame_counter_unchanged=True,no_image_reference_added=True,
        distinct_live_parent_bindings_do_not_mix=True,
        heap_and_lock_services_are_actors=True,mode_transition_queue_not_yet_attached=True,
        physical_precapture_and_display_fault_not_validated=True)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('component','cp','donor','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.component,a.cp,a.donor,a.output),indent=2))
