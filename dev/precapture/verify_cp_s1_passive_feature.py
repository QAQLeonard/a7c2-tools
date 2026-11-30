"""Native registration/dispatch with explicit original-handler stand-ins."""
import argparse,json,re,struct
from pathlib import Path
from support.build import compile_shared
from support.raw_lease_model import Fixture
from support.memory import MEM,STOP
from build_cp_s1_passive_feature import profile

STATE,VT0,VT1,MODEL,REQUEST,OUTPUT,MESSAGE=MEM+0x2000,MEM+0x1000,MEM+0x1010,MEM+0x3000,MEM+0x600,MEM+0x700,MEM+0x500
ROOT,OBJECT0,OBJECT1=0x1a52b38,0x1a52bd0,0x1a52b44


def verify(zig,cp,out):
    out.mkdir(exist_ok=False);profile(cp,out);root=Path(__file__).parent
    header=out/'s1_native_profile.h';text=header.read_text()
    for name,value in [('VTABLE0',hex(VT0)+'u'),('VTABLE1',hex(VT1)+'u'),
                       ('METHOD0','((unsigned)(__UINTPTR_TYPE__)fixture_original0)'),
                       ('METHOD1','((unsigned)(__UINTPTR_TYPE__)fixture_original1)')]:
        text=re.sub('#define S1_'+name+' .*','#define S1_'+name+' '+value,text)
    header.write_text('__attribute__((visibility("hidden"))) int fixture_original0(void*,const unsigned*);\n__attribute__((visibility("hidden"))) int fixture_original1(void*,const unsigned*);\n'+text)
    source=out/'handlers.c';source.write_text('''typedef unsigned int U;typedef __UINTPTR_TYPE__ P;
int fixture_original0(void*self,const U*message){U*s=(void*)(P)MODEL;s[0]++;s[2]=(U)(P)self;s[3]=(U)(P)message;return (int)message[1]+10;}
int fixture_original1(void*self,const U*message){U*s=(void*)(P)MODEL;s[1]++;s[2]=(U)(P)self;s[3]=(U)(P)message;return (int)message[1]+20;}
''')
    elf=out/'observer-fixture.elf';names=('cp_s1_initialize','cp_s1_request','fixture_original0','fixture_original1')
    compile_shared(zig,'arm',elf,[root/'cp_s1_passive_feature.c',source],optimization='-O2',
                   extra_flags=['-I'+str(out),'-fvisibility=hidden','-DMODEL='+str(MODEL)])
    f=Fixture(elf,cp.read_bytes(),component_names=names,component_arch='arm',guard_only_violations=True,
              extra_regions=((MEM+0x1000,0x3000),(ROOT&~4095,4096)),image_state=(),
              extra_spans=((0x3abe50,16),(0x3abe90,68),(0xae402a,6),(0xae428e,18)))
    def call(name,*args):
        value,end=f.call(name,*args);assert end==STOP;return value
    def reset():
        f.reset();f.put(ROOT+4,OBJECT0);f.put(ROOT+8,OBJECT1)
        f.put(OBJECT0,VT0);f.put(OBJECT1,VT1)
        for at,values in ((VT0,(f.symbols['fixture_original0'],0xb1ffa9,0xb1ffab)),
                          (VT1,(f.symbols['fixture_original1'],0xb2093b,0xb2093d))):
            f.u.mem_write(at,struct.pack('<3I',*values))
        assert call('cp_s1_initialize',STATE)==0
    def command(operation,index=0):
        f.u.mem_write(REQUEST,struct.pack('<8I',0,0,0,36,31,81,operation,index));f.u.mem_write(OUTPUT,bytes(64))
        status=call('cp_s1_request',STATE,REQUEST,OUTPUT)
        return status,struct.unpack('<16I',f.u.mem_read(OUTPUT,64))
    def event(kind,command,value):
        f.u.mem_write(MESSAGE-12,struct.pack('<7I',0x80020002,16,0,kind,command,value,0xabcdef))
        result,end=f.call(0x3abe90,ROOT,MESSAGE,native=True);assert end==STOP;return result
    cases=[]
    reset();assert command(1)[0]==0
    proxies=(f.get(ROOT+4),f.get(ROOT+8));assert proxies!=(OBJECT0,OBJECT1)
    assert event(0,0x100,17)==27 and event(1,0x201,19)==39
    status,row=command(4,0);assert status==0 and row[6:15]==(1,0,0x100,17,0xabcdef,0x80020002,16,27,1)
    status,row=command(4,1);assert row[6:15]==(2,1,0x201,19,0xabcdef,0x80020002,16,39,1)
    assert f.get(MODEL)==1 and f.get(MODEL+4)==1 and f.get(MODEL+8)==OBJECT1 and f.get(MODEL+12)==MESSAGE+4
    assert command(2)[0]==0 and (f.get(ROOT+4),f.get(ROOT+8))==(OBJECT0,OBJECT1)
    f.symbols['retained_callback']=f.get(f.get(proxies[0]))
    assert call('retained_callback',proxies[0],MESSAGE+4)==29
    assert command(3)[1][8]==2 and f.get(MODEL)==2
    cases.append('native_register_dispatch_restore_and_retained_callback_forward_exactly_once')
    reset();f.put(ROOT+4,OBJECT1)
    assert command(1)[0]==-116 and f.get(ROOT+4)==OBJECT1 and f.get(ROOT+8)==OBJECT1
    cases.append('foreign_object_refused_before_any_registration')
    reset();assert command(1)[0]==0;f.put(ROOT+4,OBJECT1)
    assert command(2)[0]==-116 and f.get(ROOT+4)==OBJECT1
    cases.append('detach_does_not_overwrite_foreign_replacement')
    reset();assert command(1)[0]==0
    for i in range(65):assert event(i%2,0x100,i)==i+(10 if i%2==0 else 20)
    status,row=command(3);assert row[8]==64 and row[10]==28 and row[11]==65
    assert command(2)[0]==0
    cases.append('bounded_log_overflow_never_suppresses_original_events')
    assert not f.pixel_reads
    result=dict(camera_IO=False,native_registration_and_dispatch_instructions=True,
                original_event_handlers='explicit compiled stand-ins; not camera handlers',
                sensor_or_final_RAW_release=False,cases=cases)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','cp','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.cp,a.output),indent=2))
