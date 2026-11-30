"""Publication state machine with explicit modeled cache/MMU outcomes.

Original CP malloc/free/guards execute on synthetic RAM. Native cache/MMU
ABI is checked separately; these service actors are not physical completion.
"""
import argparse,json,struct
from pathlib import Path
from support.build import compile_shared
from support.raw_lease_model import Fixture
from support.memory import MEM,STOP

HEAP,HEAP_BYTES,ROOT,MUTEX,SOURCE=0x34000000,0x200000,0x1a9ddb0,0x1b85a14,0x35000000
PUB,LEASE,OPS,HEAP_OPS,MODEL,ENTRY=MEM+0x800,MEM+0x900,MEM+0x700,MEM+0x780,MEM+0x500,MEM+0xc00
def verify(zig,cp_path,payload_path,out):
    out.mkdir(exist_ok=False);native=Path(__file__).resolve().parents[2]/'src/camera_runtime/native';payload=payload_path.read_bytes()
    source=out/'publication-model.c'
    source.write_text('''#include "cp_code_publication.h"
typedef __UINTPTR_TYPE__ P;
struct model {hr_u32 flags,fail,count,trace[48];};
static struct model*m(void){return (void*)(P)MODEL;}
static void event(hr_u32 value){struct model*s=m();s->trace[s->count++]=value;}
int model_mapping(hr_u32 address,struct cp_code_mapping*out){event(1);out->physical=address+0x10000000u;out->flags=m()->flags;
 if(m()->fail==6&&(m()->flags&3u)==3u)out->physical+=4096;return 0;}
void model_clean(hr_u32 address,hr_u32 bytes){(void)address;(void)bytes;event(2);}
int model_map(hr_u32 address,hr_u32 bytes,hr_u32 flags){(void)address;(void)bytes;event(3);
 if(m()->fail==3)return -35;m()->flags=flags;return 0;}
int model_tlb(hr_u32 address,hr_u32 bytes,hr_u32 mask){(void)address;(void)bytes;(void)mask;event(4);return m()->fail==4?-1012:0;}
int model_instruction(hr_u32 address,hr_u32 bytes,hr_u32 mask){(void)address;(void)bytes;(void)mask;event(5);return m()->fail==5?-1012:0;}
int model_command(hr_u32 op,hr_u32 a,hr_u32 b){
 struct cp_code_publication*p=(void*)(P)PUB;struct cp_heap_region*lease=(void*)(P)LEASE;
 if(op==0)return cp_heap_region_command(lease,(void*)(P)HEAP_OPS,CP_HEAP_RESERVE,7,8192,4096);
 if(op==1)return cp_code_begin(p,lease,(void*)(P)OPS,7,a,15);
 if(op==2)return cp_code_write(p,a,(void*)(P)SOURCE,b);
 if(op==3)return cp_code_seal(p);
 if(op==4)return cp_code_enter(p,a,(void*)(P)ENTRY);
 if(op==5)return cp_code_leave(p);
 if(op==6)return cp_code_drain(p);
 if(op==7)return cp_code_release(p);
 if(op==8)return cp_heap_region_command(lease,(void*)(P)HEAP_OPS,CP_HEAP_RELEASE,7,0,0);
 return -22;
}
''')
    names=('model_command','model_mapping','model_clean','model_map','model_tlb','model_instruction')
    elf=out/'publication.elf'
    compile_shared(zig,'arm',elf,[native/'cp_heap_region.c',native/'cp_code_publication.c',source],optimization='-O2',extra_flags=['-I'+str(native),*['-D'+n+'='+str(v) for n,v in dict(PUB=PUB,LEASE=LEASE,OPS=OPS,HEAP_OPS=HEAP_OPS,MODEL=MODEL,ENTRY=ENTRY,SOURCE=SOURCE).items()]])
    f=Fixture(elf,cp_path.read_bytes(),component_names=names,component_arch='arm',
        extra_regions=((HEAP,HEAP_BYTES),(ROOT&~4095,4096),(MUTEX&~4095,4096),(0x2c16000,8192),(SOURCE,8192)),
        extra_spans=((0x50b528,16),(0x50b9b8,0x1e4),(0x50e558,0x2594),(0x510aec,0x110),(0x516d00,0x100),(0x514ce4,10)),
        extra_entries=(0x50e558,0x50b528,0x510aec,0x510b8c),extra_stops=(0x50ba58,))
    def command(op,a=0,b=0):
        value,end=f.call('model_command',op,a,b);assert end==STOP;return value
    def phase():return f.get(PUB+36)
    def trace():return struct.unpack('<'+str(f.get(MODEL+8))+'I',f.u.mem_read(MODEL+12,f.get(MODEL+8)*4))
    def reset(flags=12):
        f.stack_top=0x2c17f00;f.reset()
        root,end=f.call(0x50e558,HEAP,HEAP_BYTES,native=True,thumb=False);assert end==STOP;f.put(ROOT,root)
        assert f.call(0x50b528,MUTEX,native=True,thumb=False)==(0,STOP)
        f.u.mem_write(HEAP_OPS,struct.pack('<3I',0x618aec,0x618b8c,ROOT))
        f.u.mem_write(OPS,struct.pack('<6I',HEAP_OPS,*[f.symbols[n] for n in names[1:]]))
        f.put(MODEL,flags);f.u.mem_write(SOURCE,payload)
        assert command(0)==0
    cases=[]
    for flags in (0,12):
        reset(flags);assert command(1,len(payload))==0
        assert command(2,0,len(payload))==0
        base=f.get(LEASE+28);assert bytes(f.u.mem_read(base,len(payload)))==payload
        pages=(len(payload)+4095)//4096
        assert command(3)==0 and phase()==6 and trace()==(1,)*(2*pages)+(2,3,4,5)+(1,)*pages
        assert f.get(MODEL)==flags|3
        assert command(4,0)==0 and f.get(ENTRY)==base
        assert command(6)==0 and command(7)==-16 and not f.calls
        assert command(4,0)==-16
        assert command(5)==0 and command(7)==0 and phase()==9
        assert f.calls==['0x510b8c'] and f.get(MODEL)==flags
        cases.append(dict(case='ordered_publish_drain_restore_native_free',original_memory_flags=flags,service_outcomes='modeled'))
    for fault in (3,4,5,6):
        reset();assert command(1,len(payload))==0 and command(2,0,len(payload))==0;f.put(MODEL+4,fault)
        assert command(3)<0 and phase()==10
        assert command(4)==-16 and command(8)==-16 and not f.calls
        assert f.get(LEASE+8)==2 and f.get(LEASE+60)==1
        cases.append(dict(case='failed_stage_retains_region_and_refuses_entry',fault_stage=fault,service_outcomes='modeled'))
    reset();assert command(1,len(payload))==0
    assert command(2,4,4)==-22 and command(3)==-16 and trace()==(1,)*((len(payload)+4095)//4096)
    assert command(6)==0 and command(7)==0 and f.calls==['0x510b8c']
    cases.append(dict(case='partial_upload_can_drain_without_publishing',service_outcomes='modeled'))
    reset();assert command(1,len(payload))==0 and command(2,0,len(payload))==0 and command(3)==0
    assert command(4,1)==-22 and command(4,len(payload))==-22
    assert f.get(PUB+40)==0
    assert command(6)==0;f.put(MODEL+4,3)
    assert command(7)==-35 and phase()==10 and command(8)==-16 and not f.calls
    cases.append(dict(case='restore_failure_cannot_free_RX_storage',service_outcomes='modeled'))
    assert not f.pixel_reads
    report=dict(camera_IO=False,original_allocator_and_free=True,cache_MMU_SMP_service_outcomes='explicit modeled actors',
        cases=cases,physical_publication=False)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','payload','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=verify(a.zig,a.cp,a.payload,a.output);print(len(r['cases']),'publication cases; original heap, modeled cache/MMU/SMP; no camera I/O')
