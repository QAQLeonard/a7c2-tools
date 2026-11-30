"""Feature protocol execution: original heap, explicit cache/MMU actors.

Uploaded ARM feature instructions actually run; no camera I/O, native events
or physical cross-core completion are supplied by this fixture.
"""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_PROT_ALL,UC_PROT_READ,UC_PROT_EXEC
from support.build import compile_shared
from support.raw_lease_model import Fixture
from support.memory import MEM,STOP

HEAP,ROOT,MUTEX=0x34000000,0x1a9ddb0,0x1b85a14
LOADER,SLOTS,OPS,HEAP_OPS,REQUEST,OUTPUT,MODEL=MEM+0x800,MEM+0x1000,MEM+0x700,MEM+0x780,MEM+0x600,MEM+0x500,MEM+0x3000


def verify(zig,cp_path,out):
    out.mkdir(exist_ok=False);native=Path(__file__).resolve().parents[2]/'src/camera_runtime/native'
    feature=out/'feature.c';feature.write_text('''typedef unsigned int U;
int test_initialize(U*s){s[0]=0x41424344u;s[1]++;return 0;}
int test_request(U*s,const U*m,U*out){s[2]++;out[6]=s[0];out[7]=s[1];out[8]=s[2];out[9]=m[6]+m[7];return 0;}
int test_fail_initialize(U*s){s[0]=0xdead;return -123;}
''')
    feature_elf=out/'feature.elf';compile_shared(zig,'arm',feature_elf,[feature],optimization='-O2')
    with feature_elf.open('rb') as stream:
        e=ELFFile(stream);text=e.get_section_by_name('.text');payload=text.data()
        exports={s.name:s['st_value']-text['sh_addr'] for s in e.get_section_by_name('.symtab').iter_symbols()
                 if s.name.startswith('test_')}
    model=out/'model.c';model.write_text('''#include "cp_feature_loader.h"
typedef __UINTPTR_TYPE__ P;
struct model {hr_u32 fail,events,addresses[32],flags[32];};
static struct model*state(void){return (void*)(P)MODEL;}
int model_mapping(hr_u32 address,struct cp_code_mapping*out){
 struct model*s=state();out->physical=address+0x10000000u;out->flags=12;
 for(hr_u32 i=0;i<32;i++)if(s->addresses[i]==address)out->flags=s->flags[i];return 0;
}
void model_clean(hr_u32 address,hr_u32 bytes){(void)address;(void)bytes;state()->events++;}
int model_protect(hr_u32 address,hr_u32 bytes,hr_u32 flags){
 struct model*s=state();s->events++;if(s->fail==1)return -35;
 for(hr_u32 offset=0;offset<bytes;offset+=4096u){
  hr_u32 i=0;for(;i<32;i++)if(!s->addresses[i]||s->addresses[i]==address+offset)break;
  if(i==32)return -28;s->addresses[i]=address+offset;s->flags[i]=flags;
 }return 0;
}
int model_tlb(hr_u32 address,hr_u32 bytes,hr_u32 mask){(void)address;(void)bytes;(void)mask;state()->events++;return state()->fail==2?-1012:0;}
int model_instructions(hr_u32 address,hr_u32 bytes,hr_u32 mask){(void)address;(void)bytes;(void)mask;state()->events++;return state()->fail==3?-1012:0;}
int model_request(void){return cp_feature_loader_request((void*)(P)LOADER,(void*)(P)REQUEST,(void*)(P)OUTPUT);}
int model_slot_bytes(void){return sizeof(struct cp_feature_slot);}
''')
    elf=out/'loader.elf';names=('model_request','model_slot_bytes','model_mapping','model_clean','model_protect','model_tlb','model_instructions')
    compile_shared(zig,'arm',elf,[native/'cp_heap_region.c',native/'cp_code_publication.c',native/'cp_feature_loader.c',model],
                   optimization='-O2',extra_flags=['-I'+str(native),*['-D'+k+'='+str(v) for k,v in dict(MODEL=MODEL,LOADER=LOADER,REQUEST=REQUEST,OUTPUT=OUTPUT).items()]])
    f=Fixture(elf,cp_path.read_bytes(),component_names=names,component_arch='arm',guard_only_violations=True,
        extra_regions=((HEAP,0x200000),(MEM+0x1000,0x3000),(ROOT&~4095,4096),(MUTEX&~4095,4096),(0x2c16000,8192)),
        extra_spans=((0x50b528,16),(0x50b9b8,0x1e4),(0x50e558,0x2594),(0x510aec,0x110),(0x516d00,0x100),(0x514ce4,10)),
        extra_entries=(0x50e558,0x50b528,0x510aec,0x510b8c),extra_stops=(0x50ba58,))
    admitted=[]
    def guard_feature(cpu,at,size,_):
        if HEAP<=at<HEAP+0x200000:
            assert any(base<=at<at+size<=base+len(payload) for base in admitted),'Execution outside uploaded feature'
    f.u.hook_add(UC_HOOK_CODE,guard_feature)
    def reset(capacity=2):
        admitted.clear();f.u.mem_protect(HEAP,0x200000,UC_PROT_ALL)
        f.stack_top=0x2c17f00;f.reset()
        root,end=f.call(0x50e558,HEAP,0x200000,native=True,thumb=False);assert end==STOP;f.put(ROOT,root)
        assert f.call(0x50b528,MUTEX,native=True,thumb=False)==(0,STOP)
        f.u.mem_write(HEAP_OPS,struct.pack('<3I',0x618aec,0x618b8c,ROOT))
        f.u.mem_write(OPS,struct.pack('<6I',HEAP_OPS,*[f.symbols[n] for n in names[2:]]))
        f.u.mem_write(LOADER,struct.pack('<3I',SLOTS,capacity,OPS))
    def command(op,*args):
        f.u.mem_write(REQUEST,struct.pack('<8I',0x41720005,77,0x31444c4d,op,*args,*([0]*(4-len(args)))))
        f.u.mem_write(OUTPUT,bytes(64));value,end=f.call('model_request');assert end==STOP
        return value,struct.unpack('<16I',f.u.mem_read(OUTPUT,64))
    def begin(owner=11,nonce=7):return command(32,owner,nonce,len(payload),64)
    def upload(owner=11):
        for offset in range(0,len(payload),8):
            part=payload[offset:offset+8];a,b=struct.unpack('<2I',part.ljust(8,b'\0'))
            status,reply=command(33,owner,offset,a,b);assert status==0
            assert struct.pack('<2I',*reply[12:14])[:len(part)]==part
        status,row=command(35,owner,7 if owner==11 else 8);assert status==0
        assert bytes(f.u.mem_read(row[9],len(payload)))==payload
        admitted.append(row[9]);f.u.mem_protect(row[9],4096,UC_PROT_READ|UC_PROT_EXEC)
    def commit(owner=11,nonce=7,init='test_initialize'):
        return command(34,owner,nonce,exports[init],exports['test_request'])
    cases=[]
    reset();status,first=begin();assert status==0 and first[8]==2
    code,state=first[9],first[12];assert code!=state and bytes(f.u.mem_read(state,64))==bytes(64)
    assert command(36,11,7,1,2)[0]==-16
    assert command(33,11,4,0,0)[0]==-22
    upload();assert commit()[0]==0
    # Exact uploaded code executes on synthetic RX pages. Native allocator
    # and all original routine-range guards remain active.
    cases.append(dict(case='independent_code_state_and_upload_readback'))
    assert command(36,11,7,6,9)[1][6:10]==(0x41424344,1,1,15)
    assert begin()[0]==-17 and command(35,11,8)[0]==-116
    assert f.get(state+4)==1
    assert begin(22,8)[0]==0;upload(22);assert commit(22,8)[0]==0
    assert command(36,22,8,3,4)[1][6:10]==(0x41424344,1,1,7)
    assert command(36,11,7,1,1)[1][8]==2
    assert begin(33,9)[0]==-28
    cases.append(dict(case='actual_uploaded_init_dispatch_two_modules_and_capacity',one_init_each=True))
    for failure in (1,2,3):
        reset();assert begin()[0]==0;upload();f.put(MODEL,failure)
        assert commit()[0] in (-35,-1012)
        status,row=command(35,11,7);assert status==0 and row[8]==5 and f.get(row[12])==0
        assert command(36,11,7,1,1)[0]==-16 and not f.calls
        cases.append(dict(case='publication_failure_retains_unexecuted_module',stage=failure))
    reset();assert begin()[0]==0;upload();assert commit(init='test_fail_initialize')[0]==-123
    status,row=command(35,11,7);assert row[8]==5 and f.get(row[12])==0xdead and row[14]==0
    assert command(36,11,7,1,1)[0]==-16 and begin()[0]==-17 and not f.calls
    cases.append(dict(case='native_init_failure_retained_without_retry_or_free'))
    report=dict(camera_IO=False,original_allocator_executed=True,
                cache_MMU_SMP='explicit model actors',uploaded_feature_instructions_executed=True,
                native_capture_events=False,cases=cases)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.cp,a.output),indent=2))
