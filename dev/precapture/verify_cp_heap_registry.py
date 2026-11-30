"""Multiple independent data leases on original native CP allocator code.

Heap storage and task context are explicit fixtures, not camera capacity.
"""
import argparse,json,struct
from unicorn import UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_ARM_REG_PC,UC_ARM_REG_SP
from pathlib import Path
from support.build import compile_shared
from support.raw_lease_model import Fixture
from support.memory import MEM,STOP

HEAP,HEAP_BYTES,ROOT,MUTEX=0x34000000,0x200000,0x1a9ddb0,0x1b85a14
REGISTRY,SLOTS,TOKENS=MEM+0x800,MEM+0x900,MEM+0xc00

def verify(zig,cp_path,out,*,component_bias=0):
    out.mkdir(exist_ok=False);native=Path(__file__).resolve().parents[2]/'src/camera_runtime/native'
    fixture=out/'registry-model.c'
    fixture.write_text('''#include "cp_heap_registry.h"
typedef __UINTPTR_TYPE__ P;
static const struct cp_heap_operations ops={(void*)(P)0x618aec,(void*)(P)0x618b8c,(void*)(P)0x1a9ddb0};
int model_init(void){return cp_heap_registry_init((void*)(P)REGISTRY,(void*)(P)SLOTS,2,&ops);}
int model_command(hr_u32 op,hr_u32 index,hr_u32 nonce,hr_u32 bytes){
 struct cp_heap_registry *r=(void*)(P)REGISTRY;
 struct cp_heap_token *tokens=(void*)(P)TOKENS,*t=tokens+index;
 if(op==1||op==10){struct cp_heap_request q={index+1,nonce,op==10?3:(index&1)+1,bytes,4096};return cp_heap_registry_reserve(r,&q,t);}
 if(op==2)return cp_heap_registry_retain(r,t);
 if(op==3)return cp_heap_registry_put(r,t);
 if(op==4)return cp_heap_registry_drain(r,t);
 if(op==5)return cp_heap_registry_release(r,t);
 if(op==8){volatile hr_u32*d=(void*)(tokens+2);const hr_u32*s=(void*)t;for(hr_u32 i=0;i<4;i++)d[i]=s[i];return 0;}
 const struct cp_heap_slot *s=cp_heap_registry_get(r,t);
 if(!s)return -116;
 return op==6?s->region.base:op==7?s->references:op==9?s->region.phase:-22;
}
''')
    elf=out/'heap-registry.elf'
    compile_shared(zig,'arm',elf,[native/'cp_heap_region.c',native/'cp_heap_registry.c',fixture],optimization='-O2',extra_flags=['-I'+str(native),'-DREGISTRY='+str(REGISTRY),'-DSLOTS='+str(SLOTS),'-DTOKENS='+str(TOKENS)])
    f=Fixture(elf,cp_path.read_bytes(),component_names=('model_init','model_command'),
        extra_regions=((HEAP,HEAP_BYTES),(ROOT&~4095,4096),(MUTEX&~4095,4096),(0x2c16000,8192)),
        extra_spans=((0x50b528,16),(0x50b9b8,0x1e4),(0x50e558,0x2594),(0x510aec,0x110),(0x516d00,0x100),(0x514ce4,10)),
        extra_entries=(0x50e558,0x50b528,0x510aec,0x510b8c),extra_stops=(0x50ba58,),component_arch='arm',component_bias=component_bias)
    cases=[]
    def fault(cpu,access,address,size,value,unused):
        details=dict(PC=hex(cpu.reg_read(UC_ARM_REG_PC)),SP=hex(cpu.reg_read(UC_ARM_REG_SP)),address=hex(address),size=size)
        (out/'fault.private.json').write_text(json.dumps(details,indent=2));return False
    f.u.hook_add(UC_HOOK_MEM_INVALID,fault)
    def reset(size=HEAP_BYTES):
        f.stack_top=0x2c17f00;f.reset()
        value,end=f.call(0x50e558,HEAP,size,native=True,thumb=False);assert end==STOP
        f.put(ROOT,value);assert f.call(0x50b528,MUTEX,native=True,thumb=False)==(0,STOP)
        assert f.call('model_init')==(0,STOP)
    def cmd(op,index=0,nonce=7,size=0):
        value,end=f.call('model_command',op,index,nonce,size);assert end==STOP;return value
    reset();assert cmd(1,size=65536)==0;a=cmd(6)
    assert cmd(1,1,8,16384)==0;b=cmd(6,1)
    assert cmd(1,3,10,16384)==-28 and not f.calls
    cases.append('full_caller_registry_does_not_allocate_untracked_memory')
    assert a+65536<=b or b+16384<=a
    f.u.mem_write(a,b'A'*65536);f.u.mem_write(b,b'B'*16384)
    assert cmd(4)==0 and cmd(5)==0 and f.calls==['0x510b8c']
    assert bytes(f.u.mem_read(b,16384))==b'B'*16384
    cases.append('independent_native_allocations_and_free_preserve_other_feature')
    assert cmd(1,0,9,65536)==0;assert cmd(1,0,9,65536)==-114 and not f.calls
    cases.append('duplicate_active_owner_nonce_no_allocation')
    assert cmd(2)==0 and cmd(2)==0 and cmd(4)==0
    assert cmd(2)==-16 and cmd(5)==-16 and not f.calls
    assert cmd(3)==0 and cmd(5)==-16 and cmd(3)==0 and cmd(5)==0
    assert f.calls==['0x510b8c'];assert cmd(5)==-116 and not f.calls
    cases.append('drain_rejects_new_references_and_waits_for_final_put')
    reset();assert cmd(1,size=65536)==0;assert cmd(8)==0
    assert cmd(4)==0 and cmd(5)==0;assert cmd(1,0,9,65536)==0
    assert cmd(2,2)==-116 and cmd(5,2)==-116 and not f.calls
    cases.append('reused_slot_rejects_stale_token')
    assert cmd(5)==-16 and not f.calls
    cases.append('explicit_drain_required_before_free')
    reset(65536);assert cmd(1,size=65536)==-12
    assert cmd(1,0,9,16384)==0
    cases.append('native_OOM_does_not_consume_live_registry_slot')
    reset();assert cmd(10,size=65536)==-95 and not f.calls
    cases.append('unqualified_code_kind_rejected_before_allocator')
    assert cmd(1,size=65536)==0;at=cmd(6);f.put(at-16,0)
    assert cmd(4)==0 and cmd(5)==-117 and cmd(9)==6
    assert cmd(1,1,8,16384)==0
    cases.append('corrupt_guard_retains_failed_region_but_other_feature_can_allocate')
    reset();assert cmd(1,size=65536)==0;assert f.call('model_init')==(-16,STOP) and not f.calls
    cases.append('live_registry_cannot_be_reinitialized')
    assert not f.pixel_reads
    result=dict(camera_IO=False,original_allocator_and_free=True,synthetic_heap_bytes=HEAP_BYTES,cases=cases,
        physical_multi_feature_acceptance=False,code_mapping=False,slot_bytes=112,capacity_is_caller_supplied=True,component_load_bias=hex(component_bias))
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--component-bias',type=lambda s:int(s,0),default=0)
    a=p.parse_args();r=verify(a.zig,a.cp,a.output,component_bias=a.component_bias);print(len(r['cases']),'multi-feature native-heap cases passed; synthetic storage, no camera I/O')
