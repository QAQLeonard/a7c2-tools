"""Original CP allocator plus owned-region mechanism on explicit test RAM.

Runs one compact batch. The heap base/size and task context are synthetic;
no output is a measurement of available physical camera RAM. No RAW calls,
code execution permission changes, hook installation or USB access occur.
"""
import argparse,json,struct,sys
from pathlib import Path
from support.build import compile_shared
from support.raw_lease_model import Fixture
from support.memory import MEM,STOP

HEAP,HEAP_BYTES,STATE=0x34000000,0x200000,MEM+0x800
ROOT,MUTEX=0x1a9ddb0,0x1b85a14

def verify(zig,cp_path,out):
    out.mkdir(exist_ok=False);root=Path(__file__).resolve().parents[2]
    native=root/'src/camera_runtime/native';fixture=out/'heap-model.c'
    fixture.write_text('''#include "cp_heap_region.h"
typedef __UINTPTR_TYPE__ P;
int model_command(hr_u32 op,hr_u32 nonce,hr_u32 size,hr_u32 align){
 struct cp_heap_operations ops={(void*)(P)0x618aec,(void*)(P)0x618b8c,(void*)(P)0x1a9ddb0};
 return cp_heap_region_command((void*)(P)STATE,&ops,op,nonce,size,align);
}
hr_u32 model_touch(void){
 struct cp_heap_region *s=(void*)(P)STATE;hr_u32 count=0;
 if(s->phase!=CP_HEAP_HELD)return 0;
 for(hr_u32 at=0;at<s->bytes;at+=4096){volatile hr_u32*p=(void*)(P)(s->base+at);*p=at^s->nonce;if(*p!=(at^s->nonce))return 0;count++;}
 return count;
}
''')
    elf=out/'heap-region.elf';compile_shared(zig,'thumb',elf,
        [native/'cp_heap_region.c',fixture],extra_flags=['-I'+str(native),'-DSTATE='+str(STATE)])
    cp=cp_path.read_bytes()
    f=Fixture(elf,cp,component_names=('model_command','model_touch'),
        extra_regions=((HEAP,HEAP_BYTES),(ROOT&~4095,4096),(MUTEX&~4095,4096),(0x2c16000,8192)),
        extra_spans=((0x50b528,16),(0x50b9b8,0x1e4),(0x50e558,0x2594),(0x510aec,0x110),(0x516d00,0x100),(0x514ce4,10)),
        extra_entries=(0x50e558,0x50b528,0x510aec,0x510b8c,0x50e6ec,0x50f2d0),extra_stops=(0x50ba58,))
    cases=[]
    def reset(size=HEAP_BYTES):
        f.stack_top=0x2c17f00;f.reset();f.u.mem_write(HEAP,b'\xa5'*HEAP_BYTES)
        value,end=f.call(0x50e558,HEAP,size,native=True,thumb=False)
        assert end==STOP and HEAP<=value<HEAP+size;f.put(ROOT,value)
        assert f.call(0x50b528,MUTEX,native=True,thumb=False)==(0,STOP)
    def raw():return bytes(f.u.mem_read(STATE,96))
    def state():return struct.unpack('<24I',raw())
    def command(op,nonce=7,size=0,align=0):
        value,end=f.call('model_command',op,nonce,size,align)
        assert end==STOP;return value
    for size in (16384,65536,262144):
        reset();assert command(1,size=size,align=4096)==0;s=state()
        assert s[2]==2 and s[8]==size and s[7]%4096==0 and HEAP<=s[6]<s[7]<s[7]+size<HEAP+HEAP_BYTES
        assert f.call('model_touch')==(size//4096,STOP)
        before=raw();assert command(0)==0 and raw()==before and not f.calls
        assert command(1,nonce=8,size=size,align=4096)==-16 and raw()==before and not f.calls
        assert command(2,nonce=8)==-116 and raw()==before and not f.calls
        assert command(2)==0;s2=state();assert s2[2]==4 and s2[6:8]==(0,0) and s2[11:13]==(1,1)
        assert command(2)==-16 and not f.calls
        assert command(1,nonce=7,size=size,align=4096)==-114 and not f.calls
        assert command(1,nonce=9,size=size,align=4096)==0 and state()[4]==2
        assert command(2,nonce=9)==0
        cases.append(dict(case='reserve_touch_query_release_reuse',bytes=size,alignment=4096,original_allocator=True))
    reset(65536);assert command(1,size=65536,align=4096)==-12 and state()[2]==5 and not state()[6]
    assert f.get(0x1b85a24)==12
    assert command(2)==0 and state()[2]==4
    cases.append(dict(case='native_out_of_memory_no_pointer',original_allocator=True))
    reset();f.put(ROOT,0);before=raw();assert command(1,size=65536,align=4096)==-19 and raw()==before and not f.calls
    cases.append(dict(case='heap_not_ready_no_allocation'))
    reset();assert command(1,size=65536,align=4096)==0;s=state();f.put(s[7]-16,0)
    assert command(2)==-117 and state()[2]==6 and state()[6]==s[6] and state()[12]==0 and not f.calls
    cases.append(dict(case='corrupt_guard_retains_original_allocation'))
    reset();assert command(1,size=65536,align=4096)==0;f.put(STATE+15*4,1);before=raw()
    assert command(2)==-16 and raw()==before and not f.calls
    cases.append(dict(case='published_reference_prevents_free'))
    reset();assert command(1,size=65536,align=4096)==0;f.put(ROOT,0)
    assert command(2)==-116 and state()[2]==6 and state()[12]==0 and not f.calls
    cases.append(dict(case='heap_epoch_change_retains_allocation'))
    reset();f.put(MUTEX,1)
    _,boundary=f.call('model_command',1,7,65536,4096)
    assert boundary==0x108000+0x50ba58 and state()[2]==1 and state()[11]==1
    cases.append(dict(case='native_mutex_wait_retains_caller_and_allocating_state',returned=False))
    assert not f.pixel_reads
    report=dict(schema='ORIGINAL_CP_HEAP_REGION_MECHANISM/1',camera_IO=False,
        synthetic_heap=dict(base=hex(HEAP),bytes=HEAP_BYTES),cases=cases,
        original_allocator_and_mutex_executed=True,physical_free_bytes_measured=False,
        executable_mapping_qualified=False,RAW_resource_calls=False,
        source_spans=[dict(offset=a,bytes=n) for a,n in sorted(f.code_spans)])
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=verify(a.zig,a.cp,a.output);print(len(r['cases']),'original allocator mechanism cases; no camera RAM-size claim')
if __name__=='__main__':main()
